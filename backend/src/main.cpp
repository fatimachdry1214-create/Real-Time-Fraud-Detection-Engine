
#include <iostream>
#include <string>
#include <unordered_map>
#include <deque>
#include <queue>
#include <vector>
using namespace std;
class Transaction
{
private:
    string transactionID;
    string accountID;
    string senderID;
    string receiverID;
    double amount;
    int transactionMinute;
    int riskScore;
    string status;

    bool valid;
    bool idConflict;

public:

    // Constructor
    Transaction()
    {
        amount = 0;
        transactionMinute = 0;
        riskScore = 0;
        status = "Pending";
        valid = false;
        idConflict = false;
    }

    // Input transaction
    void inputTransaction()
    {
        cout << "\nEnter Transaction ID: ";
        cin >> transactionID;

        cout << "Enter Account ID: ";
        cin >> accountID;

        cout << "Enter Sender ID: ";
        cin >> senderID;

        cout << "Enter Receiver ID: ";
        cin >> receiverID;

        cout << "Enter Amount: Rs. ";
        cin >> amount;

        cout << "Enter Transaction Time (minutes): ";
        cin >> transactionMinute;
    }

    // Getters
    string getTransactionID() const
    {
        return transactionID;
    }

    string getSenderID() const
    {
        return senderID;
    }

    string getReceiverID() const
    {
        return receiverID;
    }

    string getAccountID() const
    {
        return accountID;
    }

    int getTransactionMinute() const
    {
        return transactionMinute;
    }

    int getRiskScore() const
    {
        return riskScore;
    }

    bool isValid() const
    {
        return valid;
    }

    // Compare transaction details
    bool hasSameDetails(const Transaction& other) const
    {
        return accountID == other.accountID &&
               senderID == other.senderID &&
               receiverID == other.receiverID &&
               amount == other.amount &&
               transactionMinute == other.transactionMinute;
    }

    // Mark duplicate
    void markDuplicate()
    {
        status = "Rejected - Duplicate";
    }

    // Mark ID conflict
    void markIDConflict()
    {
        idConflict = true;
        riskScore = 50;
        status = "Review - ID Conflict";
    }

    // Validate transaction
    bool validateTransaction()
    {
        if (transactionID.empty() || accountID.empty())
            return false;

        if (senderID.empty() || receiverID.empty())
            return false;

        if (senderID == receiverID)
            return false;

        if (amount <= 0)
            return false;

        if (transactionMinute < 0 ||
            transactionMinute >= 1440)
            return false;

        return true;
    }

    // Calculate base risk
    void calculateRiskScore()
    {
        riskScore = 0;

        if (amount > 200000)
            riskScore = 60;

        else if (amount > 100000)
            riskScore = 40;

        else if (amount > 50000)
            riskScore = 20;
    }

    // Update status
    void updateStatus()
    {
        if (riskScore >= 60)
            status = "Blocked";

        else if (riskScore >= 20)
            status = "Review";

        else
            status = "Approved";
    }

    // Fraud detection
    void detectFraud()
    {
        if (!validateTransaction())
        {
            valid = false;
            status = "Rejected";
            return;
        }

        valid = true;

        calculateRiskScore();
        updateStatus();
    }

    // Add Sliding Window risk points
    void addFrequencyRisk(int points)
    {
        riskScore += points;

        if (riskScore > 100)
            riskScore = 100;

        updateStatus();
    }

    // Display transaction
    void displayTransaction()
    {
        cout << "\n-----------------------------\n";

        cout << "Transaction ID: "
             << transactionID << endl;

        cout << "Account ID: "
             << accountID << endl;

        cout << "Sender ID: "
             << senderID << endl;

        cout << "Receiver ID: "
             << receiverID << endl;

        cout << "Amount: Rs. "
             << amount << endl;

        cout << "Time: "
             << transactionMinute << " minutes\n";

        if (valid || idConflict)
            cout << "Risk Score: "
                 << riskScore << "/100\n";
        else
            cout << "Risk Score: N/A\n";

        cout << "Status: " << status << endl;
    }
};


// Sliding Window event
struct WindowEntry
{
    string accountID;
    int minute;
};


// Heap alert structure
struct Alert
{
    int riskScore;
    string transactionID;

    // Max Heap: highest risk first
    bool operator<(const Alert& other) const
    {
        return riskScore < other.riskScore;
    }
};


// DFS: Check whether a path exists
bool hasPath
(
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


// ==================================
// MAIN FUNCTION
// ==================================

int main()
{
vector<Transaction> transactions;
    // Hashing
    unordered_map<string, Transaction> transactionRecords;

    // Sliding Window
    deque<WindowEntry> window;
    unordered_map<string, int> accountCounts;

    // Heap / Priority Queue
    priority_queue<Alert> alerts;

    // Graph: Account connections
    unordered_map<string, vector<string>> graph;


    cout << "=================================\n";
    cout << "          ONEBANK SHIELD\n";
    cout << "       FRAUD DETECTION SYSTEM\n";
    cout << "=================================";
    // Input transactions
char choice = 'y';

while (choice == 'y' || choice == 'Y')
{
    Transaction t;

    cout << "\n===== New Transaction =====\n";

    t.inputTransaction();

    if (cin.fail())
    {
        cout << "\nInvalid input!\n";
        return 0;
    }

    transactions.push_back(t);

    cout << "\nAdd another transaction? (y/n): ";
    cin >> choice;
}


    // Process transactions
    for (int i = 0; i < transactions.size(); i++)
    {
        // Initial fraud analysis
        transactions[i].detectFraud();

        string id = transactions[i].getTransactionID();

        // Duplicate or ID conflict detection
        auto it = transactionRecords.find(id);

        if (it != transactionRecords.end())
        {
            if (transactions[i].hasSameDetails(it->second))
                transactions[i].markDuplicate();

            else
                transactions[i].markIDConflict();

            continue;
        }


        // Store transaction in Hash Table
        transactionRecords.insert(
            {id, transactions[i]}
        );


        // Skip invalid transactions
        if (!transactions[i].isValid())
            continue;


        string account = transactions[i].getAccountID();

        int currentMinute =
            transactions[i].getTransactionMinute();


        // Remove expired transactions
        while (!window.empty() &&
               currentMinute - window.front().minute > 5)
        {
            string oldAccount = window.front().accountID;

            accountCounts[oldAccount]--;

            window.pop_front();
        }


        // Graph: Detect transaction cycle using DFS
        string sender = transactions[i].getSenderID();
        string receiver = transactions[i].getReceiverID();

        unordered_map<string, bool> visited;

        if (hasPath(receiver, sender, graph, visited))
        {
            cout << "\nCycle detected in transaction: "
                 << transactions[i].getTransactionID()
                 << endl;

            transactions[i].addFrequencyRisk(30);
        }


        // Store transaction connection in Graph
        graph[sender].push_back(receiver);


        // Add current transaction to Sliding Window
        window.push_back({account, currentMinute});

        accountCounts[account]++;


        // Detect rapid transactions
        if (accountCounts[account] >= 3)
        {
            cout << "\nFrequent transactions detected for Account: "
                 << account << endl;

            transactions[i].addFrequencyRisk(30);
        }


        // Add transaction to Heap
        alerts.push({
            transactions[i].getRiskScore(),
            transactions[i].getTransactionID()
        });
    }
// DISPLAY GRAPH CONNECTIONS
cout << "\n======= TRANSACTION GRAPH =======\n";

for (auto& entry : graph)
{
    cout << entry.first << " -> ";

    for (string receiver : entry.second)
    {
        cout << receiver << " ";
    }

    cout << endl;
}

    // Display transaction report
    cout << "\n======= TRANSACTION REPORT =======\n";
     for (int i = 0; i < transactions.size(); i++)
    {
        transactions[i].displayTransaction();
    }


    // Display Heap alerts
    cout << "\n======= HIGH PRIORITY ALERTS =======\n";

    while (!alerts.empty())
    {
        cout << "\nTransaction ID: "
             << alerts.top().transactionID << endl;

        cout << "Risk Score: "
             << alerts.top().riskScore << "/100" << endl;

        cout << "-----------------------------\n";

        alerts.pop();
    }


    cout << "\nAll transactions analyzed!\n";

    return 0;
}

