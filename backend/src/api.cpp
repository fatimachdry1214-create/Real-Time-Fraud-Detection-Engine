#include <iostream>
#include <string>
#include <unordered_map>
#include <mutex>
#include <deque>
#include <vector>
#include <queue>
#include <mysql.h>
#include <unordered_set>
#include <unordered_map>
#include <stdexcept>
#include <cstring>
#include "httplib.h"
#include "nlohmann/json.hpp"
#include <windows.h>
#include <bcrypt.h>
#include <iomanip>
#include <sstream>
#include <chrono>
using namespace std;
using json = nlohmann::json;
string hashPassword(const string& password)
{
    const ULONGLONG iterations = 100000ULL;
    const ULONG saltSize = 16;
    const ULONG hashSize = 32;
    unsigned char salt[saltSize];
    unsigned char hash[hashSize];

    if (BCryptGenRandom(
        nullptr,
        salt,
        saltSize,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    ) < 0)
        throw runtime_error("Salt generation failed.");

    BCRYPT_ALG_HANDLE hAlg = nullptr;

    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &hAlg,
        BCRYPT_SHA256_ALGORITHM,
        nullptr,
        BCRYPT_ALG_HANDLE_HMAC_FLAG
    );

    if (status < 0)
        throw runtime_error("Algorithm initialization failed.");

    status = BCryptDeriveKeyPBKDF2(
        hAlg,
        (PUCHAR)password.data(),
        (ULONG)password.size(),
        salt,
        saltSize,
        iterations,
        hash,
        hashSize,
        0
    );

    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (status < 0)
        throw runtime_error("Password hashing failed.");

    stringstream result;
    result << iterations << ":";

    for (unsigned char c : salt)
        result << hex << setw(2) << setfill('0') << (int)c;

    result << ":";

    for (unsigned char c : hash)
        result << hex << setw(2) << setfill('0') << (int)c;

    return result.str();
}
bool verifyPassword(
    const string& password,
    const string& storedHash)
{
    try
    {
        size_t first = storedHash.find(':');
        size_t second = storedHash.find(':', first + 1);

        if (first == string::npos || second == string::npos)
            return false;

        ULONG iterations = stoul(storedHash.substr(0, first));

        string saltHex = storedHash.substr(first + 1, second - first - 1);
        string hashHex = storedHash.substr(second + 1);

        if (iterations < 100000 || iterations > 10000000 ||
            saltHex.size() != 32 || hashHex.size() != 64)
            return false;

        auto decodeHex = [](const string& input)
        {
            vector<unsigned char> output;

            for (size_t i = 0; i < input.size(); i += 2)
            {
                output.push_back(
                    static_cast<unsigned char>(
                        stoi(input.substr(i, 2), nullptr, 16)
                    )
                );
            }

            return output;
        };

        vector<unsigned char> salt = decodeHex(saltHex);
        vector<unsigned char> expected = decodeHex(hashHex);
        vector<unsigned char> actual(32);

        BCRYPT_ALG_HANDLE hAlg = nullptr;

        if (BCryptOpenAlgorithmProvider(
            &hAlg,
            BCRYPT_SHA256_ALGORITHM,
            nullptr,
            BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0)
            return false;

        NTSTATUS status = BCryptDeriveKeyPBKDF2(
            hAlg,
            (PUCHAR)password.data(),
            (ULONG)password.size(),
            salt.data(),
            static_cast<ULONG>(salt.size()),
            static_cast<ULONGLONG>(iterations),
            actual.data(),
            static_cast<ULONG>(actual.size()),
            0
        );

        BCryptCloseAlgorithmProvider(hAlg, 0);

        if (status < 0)
            return false;

        unsigned char difference = 0;

        for (size_t i = 0; i < actual.size(); i++)
            difference |= actual[i] ^ expected[i];

        return difference == 0;
    }
    catch (...)
    {
        return false;
    }
}
// Hashing
unordered_map<string, json> transactionRecords;
unordered_map<string, string> transactionFingerprints;
// Sliding Window
struct WindowEntry
{
    string accountID;
    int minute;
};

deque<WindowEntry> transactionWindow;
unordered_map<string, int> accountCounts;
// Graph
unordered_map<string, vector<string>> transactionGraph;
// Heap - Alert Structure
struct Alert
{
    string transactionID;
    int riskScore;
    string status;
};

// Compare alerts by risk score
struct AlertCompare
{
    bool operator()(const Alert& a, const Alert& b)
    {
        return a.riskScore < b.riskScore;
    }
};
// Priority Queue
priority_queue<Alert, vector<Alert>, AlertCompare> alertQueue;
// MariaDB Database Connection
MYSQL* conn = nullptr;
bool connectDatabase()
{
    conn = mysql_init(nullptr);

    if (conn == nullptr)
    {
        cout << "Database initialization failed!" << endl;
        return false;
    }
my_bool ssl_enforce = 0;
mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &ssl_enforce);
my_bool verify_ssl = 0;
mysql_options(conn, MYSQL_OPT_SSL_VERIFY_SERVER_CERT, &verify_ssl);
    if (mysql_real_connect(
        conn,
        "127.0.0.1",
        "root",
        "",
        "onebank_shield",
        3306,
        nullptr,
        0
    ) == nullptr)
    {
        cout << "Database connection failed: "
             << mysql_error(conn) << endl;

        mysql_close(conn);
        conn = nullptr;

        return false;
    }

    cout << "Database connected successfully!" << endl;
    return true;
}
mutex recordsMutex;
string generateTransactionID()
{
    unsigned char randomBytes[8];

    NTSTATUS result = BCryptGenRandom(
        nullptr,
        randomBytes,
        sizeof(randomBytes),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );

    if (result < 0)
        throw runtime_error("Transaction ID generation failed.");

    auto now = chrono::duration_cast<chrono::milliseconds>(
        chrono::system_clock::now().time_since_epoch()
    ).count();

    stringstream id;

    id << "TXN" << now << uppercase << hex << setfill('0');

    for (unsigned char byte : randomBytes)
    {
        id << setw(2) << static_cast<int>(byte);
    }

    return id.str();
}
unordered_set<string> activeAdminTokens;
unordered_map<string, string> activeCustomerTokens;
bool isAdminAuthenticated(const httplib::Request& req)
{
    string token = req.get_header_value("Authorization");

    const string prefix = "Bearer ";

    if (token.rfind(prefix, 0) != 0)
        return false;

    token = token.substr(prefix.length());

    lock_guard<mutex> lock(recordsMutex);

    return activeAdminTokens.find(token) != activeAdminTokens.end();
}
int currentMinute = 0;
// DFS - Cycle Detection
bool hasPath(
    string current,
    string target,
    unordered_map<string, vector<string>>& graph,
    unordered_map<string, bool>& visited)
{
    if (current == target)
        return true;

    visited[current] = true;

    for (string neighbor : graph[current])
    {
        if (!visited[neighbor])
        {
            if (hasPath(neighbor, target, graph, visited))
                return true;
        }
    }

    return false;
}
    int main()
{vector<unsigned char> salt = decodeHex(saltHex);
        vector<unsigned char> expected = decodeHex(hashHex);
        vector<unsigned char> actual(32);

        BCRYPT_ALG_HANDLE hAlg = nullptr;

        if (BCryptOpenAlgorithmProvider(
            &hAlg,
            BCRYPT_SHA256_ALGORITHM,
            nullptr,
            BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0)
            return false;

        NTSTATUS status = BCryptDeriveKeyPBKDF2(
            hAlg,
            (PUCHAR)password.data(),
            (ULONG)password.size(),
            salt.data(),
            static_cast<ULONG>(salt.size()),
            static_cast<ULONGLONG>(iterations),
            actual.data(),
            static_cast<ULONG>(actual.size()),
            0
        );

        BCryptCloseAlgorithmProvider(hAlg, 0);

        if (status < 0)
            return false;

        unsigned char difference = 0;

        for (size_t i = 0; i < actual.size(); i++)
            difference |= actual[i] ^ expected[i];

        return difference == 0;
    }
    catch (...)
    {
        return false;
    }
}
// Hashing
unordered_map<string, json> transactionRecords;
unordered_map<string, string> transactionFingerprints;
// Sliding Window
struct WindowEntry
{
    string accountID;
    int minute;
};

deque<WindowEntry> transactionWindow;
unordered_map<string, int> accountCounts;
// Graph
unordered_map<string, vector<string>> transactionGraph;
    if (!connectDatabase())
    {
        return 1;
    }

    httplib::Server server;

    // CORS settings
    server.set_default_headers({
        {"Access-Control-Allow-Origin", "*"},
        {"Access-Control-Allow-Methods", "GET, POST, OPTIONS"},
        {"Access-Control-Allow-Headers", "Content-Type, Authorization"}
    });

    server.Options("/api/.*",
        [](const httplib::Request& req, httplib::Response& res)
        {
            res.status = 204;
        }
    );

    // Health Check
    server.Get("/api/health",
        [](const httplib::Request& req, httplib::Response& res)
        {
            json response;
            response["status"] = "success";
            response["message"] = "OneBank Shield API is running!";

            res.set_content(response.dump(4), "application/json");
        }
    );

// Get Bank Account Details
server.Get("/api/account",
    [](const httplib::Request& req, httplib::Response& res)
    {
        MYSQL_STMT* stmt = nullptr;

        try
        {
            if (!req.has_param("id") || req.get_param_value("id").empty())
            {
                res.status = 400;
                res.set_content(
                    R"({"status":"error","message":"Account ID is required."})",
                    "application/json"
                );
                return;
            }

            string accountID = req.get_param_value("id");
// Verify admin or customer authentication
bool authorized = isAdminAuthenticated(req);

if (!authorized)
{
    string authHeader = req.get_header_value("Authorization");
    const string prefix = "Bearer ";

    if (authHeader.rfind(prefix, 0) == 0)
    {
        string customerToken = authHeader.substr(prefix.length());

        lock_guard<mutex> tokenLock(recordsMutex);

        auto it = activeCustomerTokens.find(customerToken);

        if (it != activeCustomerTokens.end() &&
            it->second == accountID)
        {
            authorized = true;
        }
    }
}

if (!authorized)
{
    res.status = 401;
    res.set_content(
        R"({"status":"error","message":"Unauthorized account access."})",
        "application/json"
    );
    return;
}
            lock_guard<mutex> lock(recordsMutex);

            stmt = mysql_stmt_init(conn);

            if (stmt == nullptr)
                throw runtime_error("Account statement initialization failed.");

            const char* query =
                "SELECT account_name, account_type, balance "
                "FROM accounts WHERE account_id = ?";

            if (mysql_stmt_prepare(stmt, query, strlen(query)) != 0)
                throw runtime_error("Account query preparation failed.");

            MYSQL_BIND input{};
            unsigned long accountIDLen = accountID.length();

            input.buffer_type = MYSQL_TYPE_STRING;
            input.buffer = accountID.data();
            input.length = &accountIDLen;

            if (mysql_stmt_bind_param(stmt, &input) != 0 ||
                mysql_stmt_execute(stmt) != 0)
            {
                throw runtime_error("Account lookup failed.");
            }

            char accountName[101]{};
            char accountType[21]{};
            double balance = 0;

            unsigned long nameLen = 0;
            unsigned long typeLen = 0;

            MYSQL_BIND output[3]{};

            output[0].buffer_type = MYSQL_TYPE_STRING;
            output[0].buffer = accountName;
            output[0].buffer_length = sizeof(accountName);
            output[0].length = &nameLen;

            output[1].buffer_type = MYSQL_TYPE_STRING;
            output[1].buffer = accountType;
            output[1].buffer_length = sizeof(accountType);
            output[1].length = &typeLen;

            output[2].buffer_type = MYSQL_TYPE_DOUBLE;
            output[2].buffer = &balance;

            if (mysql_stmt_bind_result(stmt, output) != 0)
                throw runtime_error("Account result binding failed.");

            int fetchResult = mysql_stmt_fetch(stmt);

            mysql_stmt_close(stmt);
            stmt = nullptr;

            if (fetchResult == MYSQL_NO_DATA)
            {
                res.status = 404;
                res.set_content(
                    R"({"status":"error","message":"Account not found."})",
                    "application/json"
                );
                return;
            }

            if (fetchResult != 0 ||
                nameLen >= sizeof(accountName) ||
                typeLen >= sizeof(accountType))
            {
                throw runtime_error("Unable to read account details.");
            }

            json response;

            response["status"] = "success";
            response["accountID"] = accountID;
            response["accountName"] = string(accountName, nameLen);
            response["accountType"] = string(accountType, typeLen);

            response["balance"] = balance;

            res.set_content(response.dump(4), "application/json");
        }
        catch (const exception& e)
        {
            if (stmt != nullptr)
                mysql_stmt_close(stmt);

            cerr << "ACCOUNT LOOKUP ERROR: " << e.what() << endl;

            res.status = 500;

            json errorResponse;
            errorResponse["status"] = "error";
            errorResponse["message"] = "Unable to retrieve account details.";

            res.set_content(errorResponse.dump(4), "application/json");
        }
    }
);

// CUSTOMER REGISTRATION
server.Post("/api/customer/register",
    [](const httplib::Request& req, httplib::Response& res)
{
    MYSQL_STMT* checkStmt = nullptr;
    MYSQL_STMT* insertStmt = nullptr;

    try
    {
        json data = json::parse(req.body);

        string accountID = data.at("accountID");
        string accountName = data.at("accountName");
        string username = data.at("username");
        string password = data.at("password");

        if (accountID.empty() || accountName.empty() ||
            username.size() < 3 || password.size() < 8)
        {
            res.status = 400;
            res.set_content(
                R"({"status":"error","message":"Enter valid account details, a username of at least 3 characters, and a password of at least 8 characters."})",
                "application/json"
            );
            return;
        }

        lock_guard<mutex> lock(recordsMutex);

        // Verify that the account exists and the name matches
        checkStmt = mysql_stmt_init(conn);

        const char* checkQuery =
            "SELECT account_name FROM accounts "
            "WHERE account_id = ?";

        if (!checkStmt ||
            mysql_stmt_prepare(checkStmt, checkQuery,
                               strlen(checkQuery)) != 0)
            throw runtime_error("Account verification failed.");

        MYSQL_BIND checkInput[1]{};
        unsigned long accountLen = accountID.length();

        checkInput[0].buffer_type = MYSQL_TYPE_STRING;
        checkInput[0].buffer = accountID.data();
        checkInput[0].length = &accountLen;

        if (mysql_stmt_bind_param(checkStmt, checkInput) != 0 ||
            mysql_stmt_execute(checkStmt) != 0)
            throw runtime_error("Account lookup failed.");

        char databaseName[101]{};
        unsigned long nameLen = 0;

        MYSQL_BIND checkOutput[1]{};
        checkOutput[0].buffer_type = MYSQL_TYPE_STRING;
        checkOutput[0].buffer = databaseName;
        checkOutput[0].buffer_length = sizeof(databaseName);
        checkOutput[0].length = &nameLen;

        if (mysql_stmt_bind_result(checkStmt, checkOutput) != 0)
            throw runtime_error("Account result failed.");

        int result = mysql_stmt_fetch(checkStmt);
        mysql_stmt_close(checkStmt);
        checkStmt = nullptr;

        if (result != 0 || nameLen >= sizeof(databaseName) ||
            string(databaseName, nameLen) != accountName)
        {
            res.status = 404;
            res.set_content(
                R"({"status":"error","message":"Account details do not match our records."})",
                "application/json"
            );
            return;
        }

        // Hash password before storing it
        string passwordHash = hashPassword(password);

        insertStmt = mysql_stmt_init(conn);

        const char* insertQuery =
            "INSERT INTO customers "
            "(account_id, username, password_hash) "
            "VALUES (?, ?, ?)";

        if (!insertStmt ||
            mysql_stmt_prepare(insertStmt, insertQuery,
                               strlen(insertQuery)) != 0)
            throw runtime_error("Customer registration preparation failed.");

        MYSQL_BIND params[3]{};

        unsigned long usernameLen = username.length();
        unsigned long hashLen = passwordHash.length();

        params[0].buffer_type = MYSQL_TYPE_STRING;
        params[0].buffer = accountID.data();
        params[0].length = &accountLen;

        params[1].buffer_type = MYSQL_TYPE_STRING;
        params[1].buffer = username.data();
        params[1].length = &usernameLen;

        params[2].buffer_type = MYSQL_TYPE_STRING;
        params[2].buffer = passwordHash.data();
        params[2].length = &hashLen;

        if (mysql_stmt_bind_param(insertStmt, params) != 0 ||
            mysql_stmt_execute(insertStmt) != 0)
            throw runtime_error("Username or account may already be registered.");

        mysql_stmt_close(insertStmt);
        insertStmt = nullptr;

        json response;
        response["status"] = "success";
        response["message"] = "Customer registered successfully.";

        res.set_content(response.dump(4), "application/json");
    }
    catch (const exception& e)
    {
        if (checkStmt) mysql_stmt_close(checkStmt);
        if (insertStmt) mysql_stmt_close(insertStmt);

        cerr << "CUSTOMER REGISTRATION ERROR: "
             << e.what() << endl;

        res.status = 400;

        json errorResponse;
        errorResponse["status"] = "error";
        errorResponse["message"] = e.what();

        res.set_content(errorResponse.dump(4), "application/json");
    }
});

// CUSTOMER LOGIN
server.Post("/api/customer/login",
    [](const httplib::Request& req, httplib::Response& res)
{
    MYSQL_STMT* stmt = nullptr;

    try
    {
        json data = json::parse(req.body);

        string username = data.at("username");
        string password = data.at("password");

        if (username.empty() || password.empty())
        {
            res.status = 400;
            res.set_content(
                R"({"status":"error","message":"Username and password are required."})",
                "application/json"
            );
            return;
        }

        lock_guard<mutex> lock(recordsMutex);

        stmt = mysql_stmt_init(conn);

        const char* query =
            "SELECT account_id, password_hash "
            "FROM customers WHERE username = ?";

        if (!stmt ||
            mysql_stmt_prepare(stmt, query, strlen(query)) != 0)
            throw runtime_error("Login preparation failed.");

        MYSQL_BIND input[1]{};
        unsigned long usernameLen = username.length();

        input[0].buffer_type = MYSQL_TYPE_STRING;
        input[0].buffer = username.data();
        input[0].length = &usernameLen;

        if (mysql_stmt_bind_param(stmt, input) != 0 ||
            mysql_stmt_execute(stmt) != 0)
            throw runtime_error("Login query failed.");

        char accountID[51]{};
        char storedHash[256]{};
        unsigned long accountLen = 0;
        unsigned long hashLen = 0;

        MYSQL_BIND output[2]{};

        output[0].buffer_type = MYSQL_TYPE_STRING;
        output[0].buffer = accountID;
        output[0].buffer_length = sizeof(accountID);
        output[0].length = &accountLen;

        output[1].buffer_type = MYSQL_TYPE_STRING;
        output[1].buffer = storedHash;
        output[1].buffer_length = sizeof(storedHash);
        output[1].length = &hashLen;

        if (mysql_stmt_bind_result(stmt, output) != 0)
            throw runtime_error("Login result binding failed.");

        int result = mysql_stmt_fetch(stmt);

        mysql_stmt_close(stmt);
        stmt = nullptr;

        string hashFromDB(storedHash, hashLen);

cout << "Stored hash length: " << hashFromDB.size() << endl;
cout << "Password length: " << password.size() << endl;

bool passwordMatched = verifyPassword(password, hashFromDB);

cout << "Verification result: " << passwordMatched << endl;

if (result != 0 ||
    accountLen >= sizeof(accountID) ||
    hashLen >= sizeof(storedHash) ||
    !passwordMatched)
        {
            res.status = 401;
            res.set_content(
                R"({"status":"error","message":"Invalid username or password."})",
                "application/json"
            );
            return;
        }

        unsigned char tokenBytes[32];

        if (BCryptGenRandom(
                nullptr, tokenBytes, sizeof(tokenBytes),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            throw runtime_error("Token generation failed.");

        const char hex[] = "0123456789abcdef";
        string token;

        for (unsigned char byte : tokenBytes)
        {
            token += hex[byte >> 4];
            token += hex[byte & 0x0F];
        }
activeCustomerTokens[token] = string(accountID, accountLen);
        json response;
        response["status"] = "success";
        response["message"] = "Customer login successful.";
        response["token"] = token;
        response["accountID"] = string(accountID, accountLen);

        res.set_content(response.dump(4), "application/json");
    }
    catch (const exception& e)
    {
        if (stmt) mysql_stmt_close(stmt);

        cerr << "CUSTOMER LOGIN ERROR: " << e.what() << endl;

        res.status = 400;
        res.set_content(
            R"({"status":"error","message":"Customer login failed."})",
            "application/json"
        );
    }
});

    // Create First Admin
server.Post("/api/admin/create",
    [](const httplib::Request& req, httplib::Response& res)
    {
        try
        {
            json data = json::parse(req.body);



            string username = data.at("username");
            string password = data.at("password");

            if (username.empty() || password.size() < 12)
            {
                res.status = 400;
                res.set_content(
                    R"({"status":"error","message":"Username is required and password must be at least 12 characters."})",
                    "application/json"
                );
                return;
            }

            lock_guard<mutex> lock(recordsMutex);

           if (mysql_query(conn, "SELECT admin_id FROM admins LIMIT 1") != 0)
    throw runtime_error("Admin database check failed.");

MYSQL_RES* check = mysql_store_result(conn);

if (check == nullptr)
    throw runtime_error("Admin database result failed.");

bool exists = mysql_num_rows(check) > 0;

mysql_free_result(check);

if (exists)
{
    res.status = 403;
    res.set_content(
        R"({"status":"error","message":"An administrator already exists."})",
        "application/json"
    );
    return;
}
      

            string passwordHash = hashPassword(password);

            MYSQL_STMT* insertStmt = mysql_stmt_init(conn);

            const char* insertQuery =
                "INSERT INTO admins (username, password_hash) VALUES (?, ?)";

            if (!insertStmt ||
                mysql_stmt_prepare(insertStmt, insertQuery, strlen(insertQuery)) != 0)
            {
                if (insertStmt) mysql_stmt_close(insertStmt);
                throw runtime_error("Admin creation failed.");
            }

            MYSQL_BIND params[2]{};

            unsigned long usernameLen = username.length();
            unsigned long hashLen = passwordHash.length();

            params[0].buffer_type = MYSQL_TYPE_STRING;
            params[0].buffer = username.data();
            params[0].length = &usernameLen;

            params[1].buffer_type = MYSQL_TYPE_STRING;
            params[1].buffer = passwordHash.data();
            params[1].length = &hashLen;

            if (mysql_stmt_bind_param(insertStmt, params) != 0 ||
                mysql_stmt_execute(insertStmt) != 0)
            {
                mysql_stmt_close(insertStmt);
                throw runtime_error("Admin insertion failed.");
            }

            mysql_stmt_close(insertStmt);

            res.set_content(
                R"({"status":"success","message":"Administrator created successfully."})",
                "application/json"
            );
        }
       
   catch (const std::exception& e)
{
    cerr << "ADMIN CREATE ERROR: " << e.what() << endl;

    res.status = 400;

    json errorResponse;
    errorResponse["status"] = "error";
    errorResponse["message"] = e.what();

    res.set_content(errorResponse.dump(4), "application/json");
}
    }
);
// Admin Login
server.Post("/api/admin/login",
    [](const httplib::Request& req, httplib::Response& res)
    {
        try
        {
            json data = json::parse(req.body);

            string username = data.at("username");
            string password = data.at("password");

            if (username.empty() || password.empty())
            {
                res.status = 400;
                res.set_content(
                    R"({"status":"error","message":"Username and password are required."})",
                    "application/json"
                );
                return;
            }

            lock_guard<mutex> lock(recordsMutex);

            MYSQL_STMT* stmt = mysql_stmt_init(conn);

            const char* query =
                "SELECT password_hash FROM admins WHERE username = ?";

            if (!stmt ||
                mysql_stmt_prepare(stmt, query, strlen(query)) != 0)
            {
                if (stmt) mysql_stmt_close(stmt);
                throw runtime_error("Login query failed.");
            }

            MYSQL_BIND input{};
            unsigned long usernameLen = username.length();

            input.buffer_type = MYSQL_TYPE_STRING;
            input.buffer = username.data();
            input.length = &usernameLen;

            if (mysql_stmt_bind_param(stmt, &input) != 0 ||
                mysql_stmt_execute(stmt) != 0)
            {
                mysql_stmt_close(stmt);
                throw runtime_error("Login query execution failed.");
            }

            char storedHash[256]{};
            unsigned long hashLen = 0;

            MYSQL_BIND output{};
            output.buffer_type = MYSQL_TYPE_STRING;
            output.buffer = storedHash;
            output.buffer_length = sizeof(storedHash);
            output.length = &hashLen;

            if (mysql_stmt_bind_result(stmt, &output) != 0)
            {
                mysql_stmt_close(stmt);
                throw runtime_error("Login result binding failed.");
            }

            int fetchResult = mysql_stmt_fetch(stmt);
            mysql_stmt_close(stmt);

            if (fetchResult != 0 || hashLen >= sizeof(storedHash))
            {
                res.status = 401;
                res.set_content(
                    R"({"status":"error","message":"Invalid username or password."})",
                    "application/json"
                );
                return;
            }

            string storedPasswordHash(storedHash, hashLen);

            if (!verifyPassword(password, storedPasswordHash))
            {
                res.status = 401;
                res.set_content(
                    R"({"status":"error","message":"Invalid username or password."})",
                    "application/json"
                );
                return;
            }

   // Generate a cryptographically secure random token
unsigned char randomBytes[32];

NTSTATUS result = BCryptGenRandom(
    nullptr,
    randomBytes,
    sizeof(randomBytes),
    BCRYPT_USE_SYSTEM_PREFERRED_RNG
);

if (result != 0)
{
    throw runtime_error("Secure token generation failed.");
}

stringstream tokenStream;

for (unsigned char byte : randomBytes)
{
    tokenStream << hex
                << setw(2)
                << setfill('0')
                << static_cast<int>(byte);
}

string token = tokenStream.str();

// Store token (recordsMutex is already locked above)
activeAdminTokens.insert(token);

json response;
response["status"] = "success";
response["message"] = "Admin login successful.";
response["token"] = token;

res.set_content(response.dump(4), "application/json");
        }
        catch (...)
        {
            res.status = 400;
            res.set_content(
                R"({"status":"error","message":"Login failed."})",
                "application/json"
            );
        }
    }
);
// Admin Dashboard Statistics
server.Get("/api/admin/stats",
    [](const httplib::Request& req, httplib::Response& res)
    {
        try
{
    if (!isAdminAuthenticated(req))
    {
        res.status = 401;
        res.set_content(
            R"({"status":"error","message":"Unauthorized access."})",
            "application/json"
        );
        return;
    }

    lock_guard<mutex> lock(recordsMutex);

            json stats;

            const char* queries[] = {
                "SELECT COUNT(*) FROM transactions",
                "SELECT COUNT(*) FROM transactions WHERE transaction_status = 'Approved'",
                "SELECT COUNT(*) FROM transactions WHERE transaction_status = 'Review'",
                "SELECT COUNT(*) FROM transactions WHERE transaction_status = 'Blocked'"
            };

            const char* keys[] = {
                "totalTransactions",
                "approvedTransactions",
                "reviewTransactions",
                "blockedTransactions"
            };

            for (int i = 0; i < 4; i++)
            {
                if (mysql_query(conn, queries[i]) != 0)
                    throw runtime_error("Statistics query failed.");

                MYSQL_RES* result = mysql_store_result(conn);

                if (result == nullptr)
                    throw runtime_error("Statistics result failed.");

                MYSQL_ROW row = mysql_fetch_row(result);

                stats[keys[i]] = row ? stoll(row[0]) : 0;

                mysql_free_result(result);
            }

            stats["status"] = "success";

            res.set_content(stats.dump(4), "application/json");
        }
        catch (...)
        {
            res.status = 500;
            res.set_content(
                R"({"status":"error","message":"Unable to retrieve dashboard statistics."})",
                "application/json"
            );
        }
    }
);
// Admin Live Transaction Records
server.Get("/api/admin/transactions",
    [](const httplib::Request& req, httplib::Response& res)
    {
        try
        {
            if (!isAdminAuthenticated(req))
            {
                res.status = 401;
                res.set_content(
                    R"({"status":"error","message":"Unauthorized access."})",
                    "application/json"
                );
                return;
            }

            lock_guard<mutex> lock(recordsMutex);
            const char* query =
    "SELECT transaction_id, account_id, account_type, "
    "sender_id, receiver_id, amount, transaction_minute, "
    "risk_score, transaction_status, detection_reason "
    "FROM transactions "
    "ORDER BY transaction_minute DESC LIMIT 100";

            if (mysql_query(conn, query) != 0)
                throw runtime_error("Transaction query failed.");

            MYSQL_RES* result = mysql_store_result(conn);

            if (result == nullptr)
                throw runtime_error("Transaction result failed.");

            json transactions = json::array();

            MYSQL_ROW row;

            while ((row = mysql_fetch_row(result)))
            {
                json transaction;

                transaction["transactionID"] = row[0] ? row[0] : "";
transaction["accountID"] = row[1] ? row[1] : "";
transaction["accountType"] = row[2] ? row[2] : "";
transaction["senderID"] = row[3] ? row[3] : "";
transaction["receiverID"] = row[4] ? row[4] : "";
transaction["amount"] = row[5] ? row[5] : "0";
transaction["transactionMinute"] = row[6] ? row[6] : "0";
transaction["riskScore"] = row[7] ? row[7] : "0";
transaction["status"] = row[8] ? row[8] : "";
transaction["detectionReason"] = row[9] ? row[9] : "";

                transactions.push_back(transaction);
            }

            mysql_free_result(result);

            json response;
            response["status"] = "success";
            response["totalRecords"] = transactions.size();
            response["transactions"] = transactions;

            res.set_content(response.dump(4), "application/json");
        }
        catch (...)
        {
            res.status = 500;

            res.set_content(
                R"({"status":"error","message":"Unable to retrieve transactions."})",
                "application/json"
            );
        }
    }
);

server.Get("/api/customer/transactions",
    [](const httplib::Request& req, httplib::Response& res)
    {
        try
        {
            string authHeader = req.get_header_value("Authorization");
            const string prefix = "Bearer ";

            if (authHeader.rfind(prefix, 0) != 0)
            {
                res.status = 401;
                res.set_content(
                    R"({"status":"error","message":"Please log in."})",
                    "application/json"
                );
                return;
            }

            string customerToken = authHeader.substr(prefix.length());

            lock_guard<mutex> lock(recordsMutex);

            auto it = activeCustomerTokens.find(customerToken);

            if (it == activeCustomerTokens.end())
            {
                res.status = 401;
                res.set_content(
                    R"({"status":"error","message":"Invalid customer session."})",
                    "application/json"
                );
                return;
            }

            string accountID = it->second;

            char escapedAccountID[101];
            mysql_real_escape_string(
                conn,
                escapedAccountID,
                accountID.c_str(),
                accountID.length()
            );

            string query =
                "SELECT transaction_id, account_id, account_type, "
                "sender_id, receiver_id, amount, transaction_minute, "
                "risk_score, transaction_status, detection_reason "
                "FROM transactions WHERE account_id = '" +
string(escapedAccountID) +
"' OR sender_id = '" +
string(escapedAccountID) +
"' OR receiver_id = '" +
string(escapedAccountID) +
"' ORDER BY transaction_minute DESC LIMIT 100";
            if (mysql_query(conn, query.c_str()) != 0)
                throw runtime_error("Customer transaction query failed.");

            MYSQL_RES* result = mysql_store_result(conn);

            if (result == nullptr)
                throw runtime_error("Customer transaction result failed.");

            json transactions = json::array();
            MYSQL_ROW row;

            while ((row = mysql_fetch_row(result)))
            {
                json transaction;

                transaction["transactionID"] = row[0] ? row[0] : "";
                transaction["accountID"] = row[1] ? row[1] : "";
                transaction["accountType"] = row[2] ? row[2] : "";
                transaction["senderID"] = row[3] ? row[3] : "";
                transaction["receiverID"] = row[4] ? row[4] : "";
                transaction["amount"] = row[5] ? row[5] : "0";
                transaction["transactionMinute"] = row[6] ? row[6] : "0";
                transaction["riskScore"] = row[7] ? row[7] : "0";
                transaction["status"] = row[8] ? row[8] : "";
                transaction["detectionReason"] = row[9] ? row[9] : "";

                transactions.push_back(transaction);
            }

            mysql_free_result(result);

            json response;
            response["status"] = "success";
            response["totalRecords"] = transactions.size();
            response["transactions"] = transactions;

            res.set_content(response.dump(4), "application/json");
        }
        catch (...)
        {
            res.status = 500;
            res.set_content(
                R"({"status":"error","message":"Unable to retrieve customer transactions."})",
                "application/json"
            );
        }
    }
);

    // Analyze Transaction
    server.Post("/api/analyze",
       [](const httplib::Request& req, httplib::Response& res)
{
    unique_lock<mutex> dbLock(recordsMutex, defer_lock);
    bool transactionStarted = false;

    try
            {
                cout << "RAW REQUEST BODY: " << req.body << endl;
                json data = json::parse(req.body);
              bool isSimulation = data.value("simulation", false);
              string accountID = data.at("accountID");
              string receiverID = data.at("receiverID"); 
              string senderID = accountID;
              // CUSTOMER AND ADMIN AUTHENTICATION
bool authorized = isAdminAuthenticated(req);

if (isSimulation)
{
    if (accountID.rfind("SIM", 0) != 0 ||
        receiverID.rfind("SIM", 0) != 0)
    {
        res.status = 403;
        res.set_content(
            R"({"status":"error","message":"Simulation accounts only."})",
            "application/json"
        );
        return;
    }
}
else if (!authorized)
{
    string authHeader = req.get_header_value("Authorization");
    const string prefix = "Bearer ";

    if (authHeader.rfind(prefix, 0) == 0)
    {
        string customerToken = authHeader.substr(prefix.length());

        lock_guard<mutex> tokenLock(recordsMutex);

        auto it = activeCustomerTokens.find(customerToken);

        if (it != activeCustomerTokens.end() &&
            it->second == accountID)
        {
            authorized = true;
        }
    }

    if (!authorized)
    {
        res.status = 401;
        res.set_content(
            R"({"status":"error","message":"Please log in to make a transaction."})",
            "application/json"
        );
        return;
    }
}

double amount = data.at("amount");
int transactionMinute = data.at("transactionMinute");

string accountType;
                // 1. Validate transaction
                if (
    accountID.empty() ||
    receiverID.empty() ||
    amount <= 0 ||
    transactionMinute < 0 ||
    transactionMinute >= 1440 ||
    senderID == receiverID
)
{
    res.status = 400;

    res.set_content(
        R"({"status":"error","message":"Invalid transaction details."})",
        "application/json"
    );

    return;
}
                // 2. Hashing - Detect identical transaction details
dbLock.lock();
// Start database transaction
if (mysql_query(conn, "START TRANSACTION") != 0)
{
    throw runtime_error("Unable to start database transaction.");
}

transactionStarted = true;
// Fetch sender account details from database

MYSQL_STMT* accountStmt = mysql_stmt_init(conn);

if (accountStmt == nullptr)
    throw runtime_error("Account query initialization failed.");

const char* accountQuery =
    "SELECT account_type, balance FROM accounts WHERE account_id = ? FOR UPDATE";

if (mysql_stmt_prepare(accountStmt, accountQuery, strlen(accountQuery)) != 0)
{
    mysql_stmt_close(accountStmt);
    throw runtime_error("Account query preparation failed.");
}

unsigned long accountIDLength = accountID.length();

MYSQL_BIND accountInput{};
accountInput.buffer_type = MYSQL_TYPE_STRING;
accountInput.buffer = accountID.data();
accountInput.length = &accountIDLength;

if (mysql_stmt_bind_param(accountStmt, &accountInput) != 0 ||
    mysql_stmt_execute(accountStmt) != 0)
{
    mysql_stmt_close(accountStmt);
    throw runtime_error("Sender account lookup failed.");
}

char databaseAccountType[21]{};
double senderBalance = 0;
unsigned long accountTypeLength = 0;

MYSQL_BIND accountOutput[2]{};

accountOutput[0].buffer_type = MYSQL_TYPE_STRING;
accountOutput[0].buffer = databaseAccountType;
accountOutput[0].buffer_length = sizeof(databaseAccountType);
accountOutput[0].length = &accountTypeLength;

accountOutput[1].buffer_type = MYSQL_TYPE_DOUBLE;
accountOutput[1].buffer = &senderBalance;

if (mysql_stmt_bind_result(accountStmt, accountOutput) != 0)
{
    mysql_stmt_close(accountStmt);
    throw runtime_error("Sender account result binding failed.");
}

int accountResult = mysql_stmt_fetch(accountStmt);
mysql_stmt_close(accountStmt);

if (accountResult == MYSQL_NO_DATA)
{
    mysql_query(conn, "ROLLBACK");
    transactionStarted = false;
    res.status = 404;
    res.set_content(
        R"({"status":"error","message":"Sender account not found."})",
        "application/json"
    );
    return;
}

if (accountResult != 0 || accountTypeLength >= sizeof(databaseAccountType))
    throw runtime_error("Unable to read sender account.");

accountType = string(databaseAccountType, accountTypeLength);
if (amount > senderBalance)
{
    mysql_query(conn, "ROLLBACK");
    transactionStarted = false;
    res.status = 400;

    res.set_content(
        R"({"status":"error","message":"Insufficient account balance."})",
        "application/json"
    );

    return;
}
// Verify receiver account exists

MYSQL_STMT* receiverStmt = mysql_stmt_init(conn);

if (receiverStmt == nullptr)
    throw runtime_error("Receiver query initialization failed.");

const char* receiverQuery =
    "SELECT account_id FROM accounts WHERE account_id = ? FOR UPDATE";

if (mysql_stmt_prepare(receiverStmt, receiverQuery, strlen(receiverQuery)) != 0)
{
    mysql_stmt_close(receiverStmt);
    throw runtime_error("Receiver query preparation failed.");
}

unsigned long receiverIDLength = receiverID.length();

MYSQL_BIND receiverInput{};
receiverInput.buffer_type = MYSQL_TYPE_STRING;
receiverInput.buffer = receiverID.data();
receiverInput.length = &receiverIDLength;

if (mysql_stmt_bind_param(receiverStmt, &receiverInput) != 0 ||
    mysql_stmt_execute(receiverStmt) != 0)
{
    mysql_stmt_close(receiverStmt);
    throw runtime_error("Receiver account lookup failed.");
}

char verifiedReceiverID[51]{};

MYSQL_BIND receiverOutput{};
receiverOutput.buffer_type = MYSQL_TYPE_STRING;
receiverOutput.buffer = verifiedReceiverID;
receiverOutput.buffer_length = sizeof(verifiedReceiverID);

if (mysql_stmt_bind_result(receiverStmt, &receiverOutput) != 0)
{
    mysql_stmt_close(receiverStmt);
    throw runtime_error("Receiver result binding failed.");
}

int receiverResult = mysql_stmt_fetch(receiverStmt);
mysql_stmt_close(receiverStmt);

if (receiverResult == MYSQL_NO_DATA)
{
    mysql_query(conn, "ROLLBACK");

    transactionStarted = false;
    res.status = 404;
    res.set_content(
        R"({"status":"error","message":"Receiver account not found."})",
        "application/json"
    );
    return;
}

if (receiverResult != 0)
    throw runtime_error("Unable to verify receiver account.");
json fingerprintData = {
    {"accountID", accountID},
    {"accountType", accountType},
    {"senderID", senderID},
    {"receiverID", receiverID},
    {"amount", amount},
    {"transactionMinute", transactionMinute}
};

string fingerprint = fingerprintData.dump();

auto duplicate = transactionFingerprints.find(fingerprint);

if (duplicate != transactionFingerprints.end())
{
    mysql_query(conn, "ROLLBACK");
    transactionStarted = false;
    json response;
    response["status"] = "error";
    response["transactionID"] = duplicate->second;
    response["transactionStatus"] = "Rejected - Duplicate";
    response["message"] = "Identical transaction already detected.";

    res.status = 409;
    res.set_content(response.dump(4), "application/json");
    return;
}

// Generate a new bank transaction ID
string transactionID = generateTransactionID();


                // 4. Calculate base risk
                int riskScore = 0;
                vector<string> detectionReasons;
                // Account Type Transaction Limits
double transactionLimit = 0;

if (accountType == "Current")
    transactionLimit = 200000;

else if (accountType == "Business")
    transactionLimit = 1000000;

else if (accountType == "Savings")
    transactionLimit = 100000;

// Check Account Type Limit
if (amount > transactionLimit)
{
    riskScore += 30;

    detectionReasons.push_back(
        "Account Limit Exceeded - Transaction exceeds the " +
        accountType + " account limit."
    );
}
                // Amount-Based Risk
// Amount-Based Risk Assessment

if (amount > 200000)
{
    riskScore += 20;

    detectionReasons.push_back(
        "High Amount - Transaction exceeds Rs. 200,000."
    );
}
else if (amount > 100000)
{
    riskScore += 15;

    detectionReasons.push_back(
        "Elevated Amount - Transaction exceeds Rs. 100,000."
    );
}
else if (amount > 50000)
{
    riskScore += 10;

    detectionReasons.push_back(
        "Unusual Amount - Transaction exceeds Rs. 50,000."
    );
}

// High-Value Transaction Risk
if (amount > 500000)
{
    riskScore += 40;

    detectionReasons.push_back(
        "High-Value Transaction - Amount exceeds Rs. 500,000."
    );
}
// 5. Sliding Window Fraud Detection

// Remove transactions older than 5 minutes
while (!transactionWindow.empty() &&
       transactionMinute - transactionWindow.front().minute > 5)
{
    string oldAccount = transactionWindow.front().accountID;

    accountCounts[oldAccount]--;

    transactionWindow.pop_front();
}


// Detect frequent transactions
if (accountCounts[accountID] + 1 >= 3)
{
    riskScore += 30;

    detectionReasons.push_back(
        "Frequent Transactions - 3 or more transactions within 5 minutes."
    );

    if (riskScore > 100)
        riskScore = 100;
}
// Detect frequent transactions
// 6. Graph + DFS Fraud Detection

unordered_map<string, bool> visited;

// Check whether a path already exists
// from receiver to sender
if (hasPath(receiverID, senderID, transactionGraph, visited))
{
    riskScore += 30;
detectionReasons.push_back(
    "Cycle Detected - Suspicious transaction cycle found ."
);
    if (riskScore > 100)
        riskScore = 100;
}



                // 5. Determine status
                string transactionStatus;

                if (riskScore >= 60)
                    transactionStatus = "Blocked";

                else if (riskScore >= 20)
                    transactionStatus = "Review";

                else
                    transactionStatus = "Approved";
                    string detectionReason = "";

for (const string& reason : detectionReasons)
{
    if (!detectionReason.empty())
        detectionReason += "; ";

    detectionReason += reason;
}

if (detectionReason.empty())
    detectionReason = "No suspicious activity detected";
    if (detectionReasons.empty())
    detectionReasons.push_back(detectionReasonn)
     // Save transaction in MariaDB
MYSQL_STMT* stmt = mysql_stmt_init(conn);

if (stmt == nullptr)
{
    throw runtime_error("Database statement initialization failed.");
}

const char* query =
    "INSERT INTO transactions "
    "(transaction_id, account_id,account_type, sender_id, receiver_id, "
    "amount, transaction_minute, risk_score, transaction_status,detection_reason) "

    "VALUES (?, ?, ?, ?, ?, ?, ?, ?,?,?)";

if (mysql_stmt_prepare(stmt, query, strlen(query)) != 0)
{
    string error = mysql_stmt_error(stmt);
    mysql_stmt_close(stmt);
    throw runtime_error("Database prepare failed: " + error);
}
// Bind transaction values
// Bind transaction values
MYSQL_BIND params[10]{};

unsigned long idLen = transactionID.length();
unsigned long accountLen = accountID.length();
unsigned long accountTypeLen = accountType.length();
unsigned long senderLen = senderID.length();
unsigned long receiverLen = receiverID.length();
unsigned long statusLen = transactionStatus.length();
unsigned long reasonLen = detectionReason.length();

// 0. Transaction ID
params[0].buffer_type = MYSQL_TYPE_STRING;
params[0].buffer = const_cast<char*>(transactionID.c_str());
params[0].length = &idLen;

// 1. Account ID
params[1].buffer_type = MYSQL_TYPE_STRING;
params[1].buffer = const_cast<char*>(accountID.c_str());
params[1].length = &accountLen;

// 2. Account Type
params[2].buffer_type = MYSQL_TYPE_STRING;
params[2].buffer = const_cast<char*>(accountType.c_str());
params[2].length = &accountTypeLen;

// 3. Sender ID
params[3].buffer_type = MYSQL_TYPE_STRING;
params[3].buffer = const_cast<char*>(senderID.c_str());
params[3].length = &senderLen;

// 4. Receiver ID
params[4].buffer_type = MYSQL_TYPE_STRING;
params[4].buffer = const_cast<char*>(receiverID.c_str());
params[4].length = &receiverLen;

// 5. Amount
params[5].buffer_type = MYSQL_TYPE_DOUBLE;
params[5].buffer = &amount;

// 6. Transaction Minute
params[6].buffer_type = MYSQL_TYPE_LONG;
params[6].buffer = &transactionMinute;

// 7. Risk Score
params[7].buffer_type = MYSQL_TYPE_LONG;
params[7].buffer = &riskScore;

// 8. Transaction Status
params[8].buffer_type = MYSQL_TYPE_STRING;
params[8].buffer = const_cast<char*>(transactionStatus.c_str());
params[8].length = &statusLen;

// 9. Detection Reason
params[9].buffer_type = MYSQL_TYPE_STRING;
params[9].buffer = const_cast<char*>(detectionReason.c_str());
params[9].length = &reasonLen;
// Execute database insertion
if (mysql_stmt_bind_param(stmt, params) != 0)
{
    string error = mysql_stmt_error(stmt);
    mysql_stmt_close(stmt);
    throw runtime_error("Database binding failed: " + error);
}

if (mysql_stmt_execute(stmt) != 0)
{
    string error = mysql_stmt_error(stmt);
    mysql_stmt_close(stmt);
    throw runtime_error("Database insertion failed: " + error);
}
mysql_stmt_close(stmt);

cout << "Transaction saved in database!" << endl;

// Debit sender only when transaction is Approved
if (transactionStatus == "Approved" && !isSimulation)
{
    MYSQL_STMT* debitStmt = mysql_stmt_init(conn);

    if (debitStmt == nullptr)
        throw runtime_error("Sender debit initialization failed.");

    const char* debitQuery =
        "UPDATE accounts "
        "SET balance = balance - ? "
        "WHERE account_id = ? AND balance >= ?";

    if (mysql_stmt_prepare(debitStmt, debitQuery, strlen(debitQuery)) != 0)
    {
        mysql_stmt_close(debitStmt);
        throw runtime_error("Sender debit preparation failed.");
    }

    MYSQL_BIND debitParams[3]{};

    unsigned long debitAccountLength = accountID.length();

    debitParams[0].buffer_type = MYSQL_TYPE_DOUBLE;
    debitParams[0].buffer = &amount;

    debitParams[1].buffer_type = MYSQL_TYPE_STRING;
    debitParams[1].buffer = accountID.data();
    debitParams[1].length = &debitAccountLength;

    debitParams[2].buffer_type = MYSQL_TYPE_DOUBLE;
    debitParams[2].buffer = &amount;

    if (mysql_stmt_bind_param(debitStmt, debitParams) != 0 ||
        mysql_stmt_execute(debitStmt) != 0)
    {
        mysql_stmt_close(debitStmt);
        throw runtime_error("Sender debit failed.");
    }

    my_ulonglong affectedRows = mysql_stmt_affected_rows(debitStmt);

    mysql_stmt_close(debitStmt);

    if (affectedRows != 1)
        throw runtime_error("Sender balance could not be updated.");
}
// Credit receiver only when transaction is Approved
if (transactionStatus == "Approved" && !isSimulation)
{
    MYSQL_STMT* creditStmt = mysql_stmt_init(conn);

    if (creditStmt == nullptr)
        throw runtime_error("Receiver credit initialization failed.");

    const char* creditQuery =
        "UPDATE accounts "
        "SET balance = balance + ? "
        "WHERE account_id = ?";

    if (mysql_stmt_prepare(creditStmt, creditQuery, strlen(creditQuery)) != 0)
    {
        mysql_stmt_close(creditStmt);
        throw runtime_error("Receiver credit preparation failed.");
    }

    MYSQL_BIND creditParams[2]{};

    unsigned long receiverLength = receiverID.length();

    creditParams[0].buffer_type = MYSQL_TYPE_DOUBLE;
    creditParams[0].buffer = &amount;

    creditParams[1].buffer_type = MYSQL_TYPE_STRING;
    creditParams[1].buffer = receiverID.data();
    creditParams[1].length = &receiverLength;

    if (mysql_stmt_bind_param(creditStmt, creditParams) != 0 ||
        mysql_stmt_execute(creditStmt) != 0)
    {
        mysql_stmt_close(creditStmt);
        throw runtime_error("Receiver credit failed.");
    }

    my_ulonglong affectedRows = mysql_stmt_affected_rows(creditStmt);

    mysql_stmt_close(creditStmt);

    if (affectedRows != 1)
        throw runtime_error("Receiver balance could not be updated.");
}
// Commit transaction and balance updates
if (mysql_query(conn, "COMMIT") != 0)
{
    throw runtime_error("Database transaction commit failed.");
}
transactionStarted = false;
// Fetch updated account balances safely
auto getAccountBalance = [](const string& id) -> double
{
    MYSQL_STMT* balanceStmt = mysql_stmt_init(conn);

    if (balanceStmt == nullptr)
        throw runtime_error("Balance statement initialization failed.");

    const char* query =
        "SELECT balance FROM accounts WHERE account_id = ?";

    if (mysql_stmt_prepare(balanceStmt, query, strlen(query)) != 0)
    {
        mysql_stmt_close(balanceStmt);
        throw runtime_error("Balance query preparation failed.");
    }

    MYSQL_BIND input{};
    unsigned long idLength = id.length();

    input.buffer_type = MYSQL_TYPE_STRING;
    input.buffer = const_cast<char*>(id.c_str());
    input.length = &idLength;

    if (mysql_stmt_bind_param(balanceStmt, &input) != 0 ||
        mysql_stmt_execute(balanceStmt) != 0)
    {
        mysql_stmt_close(balanceStmt);
        throw runtime_error("Balance query execution failed.");
    }

    double balance = 0;

    MYSQL_BIND output{};
    output.buffer_type = MYSQL_TYPE_DOUBLE;
    output.buffer = &balance;

    if (mysql_stmt_bind_result(balanceStmt, &output) != 0)
    {
        mysql_stmt_close(balanceStmt);
        throw runtime_error("Balance result binding failed.");
    }

    int result = mysql_stmt_fetch(balanceStmt);
    mysql_stmt_close(balanceStmt);

    if (result != 0)
        throw runtime_error("Unable to fetch account balance.");

    return balance;
};

double updatedSenderBalance = getAccountBalance(accountID);
double updatedReceiverBalance = getAccountBalance(receiverID);
// Update in-memory records after successful database commit
transactionRecords[transactionID] = fingerprintData;
transactionFingerprints[fingerprint] = transactionID;

// Update sliding window
transactionWindow.push_back({accountID, transactionMinute});
accountCounts[accountID]++;

// Update transaction graph
transactionGraph[senderID].push_back(receiverID);
// Add transaction to Priority Queue
                  alertQueue.push({
                  transactionID,
                  riskScore,
                  transactionStatus
                  });
                // 6. Send response
                json response;
response["status"] = "success";
response["transactionID"] = transactionID;
response["accountID"] = accountID;
response["senderID"] = senderID;
response["receiverID"] = receiverID;
response["amount"] = amount;
response["accountType"] = accountType;
response["senderBalance"] = updatedSenderBalance;
response["receiverBalance"] = updatedReceiverBalance;
response["riskScore"] = riskScore;
response["transactionStatus"] = transactionStatus;
response["detectionReasons"] = detectionReasons;

// Transaction date and time
auto now = chrono::system_clock::now();
time_t currentTime = chrono::system_clock::to_time_t(now);

tm localTime{};
localtime_s(&localTime, &currentTime);

stringstream dateTime;
dateTime << put_time(&localTime, "%Y-%m-%d %H:%M:%S");

response["transactionDateTime"] = dateTime.str();
                
                // Highest Priority Alert
  if (!alertQueue.empty())
{
    response["highestPriorityAlert"] = {
        {"transactionID", alertQueue.top().transactionID},
        {"riskScore", alertQueue.top().riskScore},
        {"status", alertQueue.top().status}
    };
}
                res.set_content(response.dump(4), "application/json");
            }
        catch (const std::exception& e)
{
    if (transactionStarted)
{
    mysql_query(conn, "ROLLBACK");
    transactionStarted = false;

}
    cerr << "ANALYZE ERROR: " << e.what() << endl;

    res.status = 500;

    json errorResponse;
    errorResponse["status"] = "error";
    errorResponse["message"] = e.what();

    res.set_content(errorResponse.dump(4), "application/json");
}
catch (...)
{
    if (transactionStarted)
    {
        mysql_query(conn, "ROLLBACK");
        transactionStarted = false;
    }

    cerr << "UNKNOWN ANALYZE ERROR!" << endl;

    res.status = 500;

    res.set_content(
        R"({"status":"error","message":"Unknown server error."})",
        "application/json"
    );
}
           
        }
    );

    cout << "\n================================\n";
    cout << "       ONEBANK SHIELD API\n";
    cout << "================================\n";
    cout << "Server: http://localhost:8080\n";
    cout << "Press Ctrl + C to stop the server."<<endl;

    server.listen("127.0.0.1", 8080);

    return 0;
}
