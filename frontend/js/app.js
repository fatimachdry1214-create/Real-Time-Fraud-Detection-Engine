const analyzeBtn = document.getElementById("analyzeBtn");
// Dashboard statistics (current browser session)
let totalCount = 0;
let approvedCount = 0;
let fraudCount = 0;
let blockedCount = 0;

// Store transactions analyzed during this session
const transactions = [];

// Chart references
let transactionChart = null;
let fraudChart = null;
// SIMULATED LIVE TRANSACTION STREAM
let simulationRunning = false;
let simulationTimer = null;
// SIMULATION ANALYTICS COUNTERS
let simTotal = 0;
let simApproved = 0;
let simReview = 0;
let simBlocked = 0;
let simulationMinute =
    new Date().getHours() * 60 + new Date().getMinutes();

const startSimulationBtn =
    document.getElementById("startSimulation");

const stopSimulationBtn =
    document.getElementById("stopSimulation");

const simulationStatus =
    document.getElementById("simulationStatus");

// INITIALIZE CHARTS
function initializeCharts() {

    if (typeof Chart === "undefined") {
        console.error("Chart.js is not loaded!");
        return;
    }

    Chart.defaults.color = "#8796b0";
    Chart.defaults.font.family = "Inter";

    const transactionCanvas =
        document.getElementById("transactionChart");

    const fraudCanvas =
        document.getElementById("fraudChart");

    if (!transactionCanvas || !fraudCanvas) {
        console.error("Chart canvas not found!");
        return;
    }

    transactionChart = new Chart(transactionCanvas, {
        type: "line",

        data: {
            labels: [],

            datasets: [{
                label: "Risk Score",
                data: [],
                borderColor: "#4388ff",
                backgroundColor: "rgba(67,136,255,0.15)",
                fill: true,
                tension: 0.4,
                pointBackgroundColor: "#22d3ee",
                pointRadius: 5
            }]
        },

        options: {
            responsive: true,
            maintainAspectRatio: false,

            scales: {
                y: {
                    beginAtZero: true,
                    max: 100,
                    grid: {
                        color: "#243249"
                    }
                },

                x: {
                    grid: {
                        display: false
                    }
                }
            },

            plugins: {
                legend: {
                    labels: {
                        color: "#cbd7e9"
                    }
                }
            }
        }
    });


    fraudChart = new Chart(fraudCanvas, {
        type: "doughnut",

        data: {
            labels: ["Approved", "Fraud", "Blocked"],

            datasets: [{
                data: [0, 0, 0],

                backgroundColor: [
                    "#22c98a",
                    "#ff5b72",
                    "#a78bfa"
                ],

                borderWidth: 0,
                hoverOffset: 8
            }]
        },

        options: {
            responsive: true,
            maintainAspectRatio: false,

            plugins: {
                legend: {
                    display: false
                }
            },

            cutout: "72%"
        }
    });

}


// UPDATE DASHBOARD STATISTICS
function updateStatistics() {

    document.getElementById("totalTransactions")
        .textContent = totalCount;

    document.getElementById("approvedTransactions")
        .textContent = approvedCount;

    document.getElementById("fraudAlerts")
        .textContent = fraudCount;

    document.getElementById("blockedTransactions")
        .textContent = blockedCount;

}

function getDetectionReasons(result) {
    const raw =
        result.detectionReasons ??
        result.detectionReason ??
        result.detection_reason ??
        result.reasons ??
        result.reason;

    if (Array.isArray(raw)) {
        return raw.map(reason => String(reason));
    }

    if (typeof raw === "string" && raw.trim() !== "") {
        return [raw];
    }

    return [];
}
function shortTransactionID(id) {
    if (!id) return "N/A";
    return id.length > 12 ? id.substring(0, 12) + "..." : id;
}


function updateTransactionTable(transaction) {

    const table = document.getElementById("transactionTable");

    if (transactions.length === 1) {
        table.innerHTML = "";
    }

    const row = table.insertRow(0);

    const reasons = transaction.detectionReasons || [];

    const values = [
        shortTransactionID(transaction.transactionID),
        transaction.accountID,
        transaction.accountType,
        transaction.senderID,
        transaction.receiverID,
        transaction.amount,
        transaction.riskScore + "/100",
        transaction.transactionStatus,
        reasons.length > 0
            ? reasons.join(", ")
            : "No suspicious activity detected"
    ];

    values.forEach(value => {
        const cell = row.insertCell();
        cell.textContent = value ?? "N/A";
    });

    const actionCell = row.insertCell();

    const button = document.createElement("button");
    button.textContent = "View Details";

    button.style.cssText = `
        background:#4388ff;
        color:white;
        border:none;
        padding:7px 12px;
        border-radius:6px;
        cursor:pointer;
        font-size:11px;
    `;

    button.addEventListener("click", function () {
        showTransactionDetails(transaction);
    });

    actionCell.appendChild(button);
}
function showTransactionDetails(transaction) {

    const modal = document.getElementById("transactionModal");
    const details = document.getElementById("transactionDetails");

    details.innerHTML = "";

    const fields = [
        ["Transaction ID", transaction.transactionID],
        ["Sender Account ID", transaction.accountID],
        ["Account Type", transaction.accountType],
        ["Sender ID", transaction.senderID],
        ["Receiver Account ID", transaction.receiverID],
        ["Amount", "Rs. " + Number(transaction.amount).toLocaleString("en-PK")],
        ["Risk Score", transaction.riskScore + "/100"],
        ["Transaction Status", transaction.transactionStatus],
        ["Money Transfer",
    transaction.transactionStatus.toLowerCase().includes("approved")
        ? "Completed"
        : "Not Performed"
],
        ["Transaction Minute", transaction.transactionMinute],
        ["Detection Reasons",
            (transaction.detectionReasons || []).join(", ") ||
            "No suspicious activity detected"]
    ];

    fields.forEach(([label, value]) => {

        const row = document.createElement("div");
        row.className = "detail-row";

        const name = document.createElement("span");
        name.textContent = label;

        const content = document.createElement("span");
        content.textContent = value ?? "N/A";

        row.append(name, content);
        details.appendChild(row);

    });

    modal.style.display = "flex";
}

// DISPLAY FRAUD DETECTION RESULTS

function displayFraudResults(transaction, result)
 {

    const container =
        document.getElementById("fraudDetectionResults");

    container.innerHTML = "";

    const card = document.createElement("div");
    card.className = "empty-state";

    const heading = document.createElement("h3");
    heading.textContent = "Transaction Analysis Result";

    const id = document.createElement("p");
     id.textContent =
    "Transaction ID: " + shortTransactionID(transaction.transactionID);

    const account = document.createElement("p");
    account.textContent =
        "Account Type: " + transaction.accountType;

    const score = document.createElement("p");
    score.textContent =
        "Risk Score: " + transaction.riskScore + "/100";

    const status = document.createElement("p");
    status.textContent =
        "Status: " + transaction.transactionStatus;

    const statusText =
        transaction.transactionStatus.toLowerCase();

    if (statusText.includes("block")) {
        status.style.color = "#ff5b72";
    } else if (statusText.includes("review")) {
        status.style.color = "#fbbf24";
    } else {
        status.style.color = "#22c98a";
    }

    card.append(heading, id, account, score, status);

    const reasonHeading = document.createElement("h3");
    reasonHeading.textContent = "Detection Reasons";

    card.appendChild(reasonHeading);

    const reasons = transaction.detectionReasons || [];

    if (reasons.length > 0) {

        reasons.forEach(reason => {
            const item = document.createElement("p");
            item.textContent = "⚠ " + reason;
            card.appendChild(item);
        });

    } else {

        const note = document.createElement("p");
        note.textContent = "No suspicious activity detected.";
        card.appendChild(note);
    }

    if (result.highestPriorityAlert) {

        const alertHeading = document.createElement("p");

        alertHeading.textContent =
            "Highest Priority Alert: " +
            result.highestPriorityAlert.transactionID +
            " | Risk: " +
            result.highestPriorityAlert.riskScore;

        card.appendChild(alertHeading);
    }

    container.appendChild(card);
}



// UPDATE GRAPHS
function updateCharts() {

    if (!transactionChart || !fraudChart) {
        return;
    }

    // Latest 10 transactions
    const recent = transactions.slice(-10);

    transactionChart.data.labels =
        recent.map(t => shortTransactionID(t.transactionID));

    transactionChart.data.datasets[0].data =
        recent.map(t => t.riskScore);

    transactionChart.update();

    // Status distribution
    fraudChart.data.datasets[0].data = [
        approvedCount,
        fraudCount - blockedCount,
        blockedCount
    ];

    fraudChart.update();
}
function updateScanningStatus(message, status) {
    const scanningStatus =
        document.getElementById("scanningStatus");

    const scanningText =
        document.getElementById("scanningText");

    if (!scanningStatus || !scanningText) {
        console.error("Scanning status elements not found in HTML!");
        return;
    }

    scanningText.textContent = message;
    scanningStatus.className = "scanning-status";

    if (status) {
        scanningStatus.classList.add(status);
    }
}

// AUTOMATICALLY FETCH SENDER ACCOUNT DETAILS

const accountIDInput = document.getElementById("accountID");
const accountNameInput = document.getElementById("accountName");
const accountTypeInput = document.getElementById("accountType");
const accountBalanceInput = document.getElementById("accountBalance");
let accountDetailsLoaded = false;


accountIDInput.addEventListener("blur", async function () {

    const accountID = accountIDInput.value.trim();

    accountNameInput.value = "";
    accountTypeInput.value = "";
    accountBalanceInput.value = "";
    accountDetailsLoaded = false;

    if (!accountID) return;

    accountNameInput.value = "Loading...";
    accountTypeInput.value = "Loading...";

    try {

        const adminToken =
            sessionStorage.getItem("adminToken") ||
            localStorage.getItem("adminToken");

        if (!adminToken) {
            throw new Error("Admin session expired. Please login again.");
        }

        const response = await fetch(
            "https://humble-ranger-9383.de.deplexo.com/api/account?id=" +
            encodeURIComponent(accountID),
            {
                method: "GET",
                headers: {
                    "Authorization": "Bearer " + adminToken
                }
            }
        );

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.message || "Account not found.");
        }

        accountNameInput.value = result.accountName;
        accountTypeInput.value = result.accountType;
        accountBalanceInput.value =
            "Rs. " + Number(result.balance).toLocaleString("en-PK");

        accountDetailsLoaded = true;

        console.log("Account details loaded:", result);

    } catch (error) {

        accountNameInput.value = "";
        accountTypeInput.value = "";
        accountBalanceInput.value = "";
        accountDetailsLoaded = false;

        alert(error.message);

    }

});


// ANALYZE TRANSACTION
analyzeBtn.addEventListener("click", async function () {


const transaction = {

    accountID:
        accountIDInput.value.trim(),

    accountType:
        accountTypeInput.value,

    senderID:
        accountIDInput.value.trim(),

        receiverID:
            document.getElementById("receiverID").value.trim(),

        amount:
            Number(document.getElementById("amount").value),

        transactionMinute:
            Number(document.getElementById("transactionMinute").value)

    };


    // VALIDATION
    if (
    !transaction.accountID ||
    !transaction.accountType ||
    !transaction.senderID ||
    !accountDetailsLoaded ||
    !transaction.receiverID ||
        document.getElementById("amount").value === "" ||
        document.getElementById("transactionMinute").value === "" ||
        !Number.isFinite(transaction.amount) ||
        transaction.amount <= 0 ||
        !Number.isFinite(transaction.transactionMinute) ||
        transaction.transactionMinute < 0 ||
        transaction.transactionMinute > 1439
    ) {

        alert("Please enter valid values in all transaction fields.");
        return;

    }


    analyzeBtn.disabled = true;
analyzeBtn.textContent = "Scanning...";

updateScanningStatus(
    "⟳ Scanning transaction in real time...",
    "scanning"
);

updateScanningStatus(
    "⟳ Analyzing transaction with OneBank Shield...",
    "scanning"
);

try {

    const response = await fetch(
        "https://humble-ranger-9383.de.deplexo.com/api/analyze",
        {
            method: "POST",
            headers: {
    "Content-Type": "application/json",
    "Authorization": "Bearer " +
        (sessionStorage.getItem("adminToken") ||
         localStorage.getItem("adminToken"))
},
            body: JSON.stringify(transaction)
        }
    );

    const result = await response.json();

    console.log("API Response:", result);

    transaction.transactionID = result.transactionID;

    if (!response.ok) {
        alert(result.message || "Transaction rejected!");
        updateScanningStatus("Transaction rejected!", "failed");
        return;
    }

    // READ BACKEND RESULT
    transaction.riskScore = Number(result.riskScore);
    transaction.transactionStatus =
        result.transactionStatus || "Unknown";

    transaction.detectionReasons = getDetectionReasons(result);

    if (!Number.isFinite(transaction.riskScore)) {
        throw new Error("Invalid risk score returned by backend.");
    }

    // UPDATE COUNTERS
    totalCount++;

    const status = transaction.transactionStatus.toLowerCase();

    if (status.includes("block")) {
        blockedCount++;
        fraudCount++;
    } else if (status.includes("review")) {
        fraudCount++;
    } else if (status.includes("approved")) {
        approvedCount++;
    }

    // STORE RESULT
    transactions.push(transaction);

    // UPDATE DASHBOARD
    updateStatistics();
    updateTransactionTable(transaction);
    displayFraudResults(transaction, result);

    const balanceStatus = document.getElementById("balanceStatus");

    if (balanceStatus) {
        balanceStatus.innerHTML = `
            <h3>Balance Status</h3>
            <p>Sender Balance: Rs. ${Number(result.senderBalance).toLocaleString("en-PK")}</p>
            <p>Receiver Balance: Rs. ${Number(result.receiverBalance).toLocaleString("en-PK")}</p>
        `;
    }

    updateCharts();

    updateScanningStatus(
        "✓ Analysis Complete — Transaction Result Ready",
        "completed"
    );

    // CLEAR INPUTS AFTER SUCCESS
    accountIDInput.value = "";
    accountNameInput.value = "";
    accountTypeInput.value = "";
    accountBalanceInput.value = "";
    accountDetailsLoaded = false;

    document.getElementById("receiverID").value = "";
    document.getElementById("amount").value = "";
    document.getElementById("transactionMinute").value = "";

    console.log("Dashboard updated successfully!");

    updateScanningStatus(
        "✓ Analysis Complete — Transaction Scanned Successfully",
        "completed"
    );





    } catch (error) {

        console.error("Analysis Error:", error);
updateScanningStatus(
    "✕ Scanning Failed — Backend connection error",
    "failed"
);
        alert(
            "Cannot connect to backend or process response. " +
            "Check console for details."
        );

    } finally {

        analyzeBtn.disabled = false;
        analyzeBtn.textContent = "Analyze Transaction →";

    }

});
// UPDATE SIMULATION ANALYTICS
function updateSimulationAnalytics() {

    document.getElementById("simTotal").textContent = simTotal;

    document.getElementById("simApproved").textContent = simApproved;

    document.getElementById("simReview").textContent = simReview;

    document.getElementById("simBlocked").textContent = simBlocked;

}
// GENERATE ONE SIMULATED TRANSACTION
let simulationRequestInProgress = false;

async function runSimulationTransaction() {

    if (!simulationRunning || simulationRequestInProgress) {
        return;
    }

    simulationRequestInProgress = true;

    const amounts = [5000, 75000, 150000, 250000, 600000];

    const simulationAccounts = [
    "SIM1001",
    "SIM1002",
    "SIM1003",
    "SIM1004",
    "SIM1005"
];

const senderIndex = Math.floor(
    Math.random() * simulationAccounts.length
);

let receiverIndex;

do {
    receiverIndex = Math.floor(
        Math.random() * simulationAccounts.length
    );
} while (receiverIndex === senderIndex);

const transaction = {
    accountID: simulationAccounts[senderIndex],
    receiverID: simulationAccounts[receiverIndex],
    amount: amounts[Math.floor(Math.random() * amounts.length)],
    transactionMinute: simulationMinute,
    simulation: true
};


    simulationMinute = (simulationMinute + 1) % 1440;

    try {

        const response = await fetch(
           "https://humble-ranger-9383.de.deplexo.com/api/analyze",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify(transaction)
            }
        );

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.message || "Simulation transaction failed.");
        }

        transaction.transactionID = result.transactionID;
        transaction.accountType = result.accountType || "Current";
        transaction.senderID = transaction.accountID;
        transaction.riskScore = Number(result.riskScore);
        transaction.transactionStatus =
            result.transactionStatus || "Unknown";
        transaction.detectionReasons = getDetectionReasons(result);

        // UPDATE COUNTERS
        // UPDATE COUNTERS
totalCount++;
simTotal++;

const status = transaction.transactionStatus.toLowerCase();

if (status.includes("block")) {
    blockedCount++;
    fraudCount++;
    simBlocked++;

} else if (status.includes("review")) {
    fraudCount++;
    simReview++;

} else if (status.includes("approved")) {
    approvedCount++;
    simApproved++;
}

// UPDATE LIVE SIMULATION ANALYTICS
updateSimulationAnalytics();

        // UPDATE DASHBOARD
        transactions.push(transaction);

        updateStatistics();
        updateTransactionTable(transaction);
        displayFraudResults(transaction, result);
        updateCharts();

        const balanceStatus = document.getElementById("balanceStatus");

        if (balanceStatus) {
            balanceStatus.innerHTML = `
                <h3>Simulation Balance Status</h3>
                <p>Sender Balance: Rs. ${Number(result.senderBalance).toLocaleString("en-PK")}</p>
                <p>Receiver Balance: Rs. ${Number(result.receiverBalance).toLocaleString("en-PK")}</p>
                <p>Simulation only — balances are not changed.</p>
            `;
        }

        updateScanningStatus(
            "✓ Simulated transaction analyzed successfully",
            "completed"
        );

        if (simulationStatus) {
            simulationStatus.textContent =
                "Simulation running — Latest: " +
                transaction.transactionStatus;
        }

        console.log("Simulated transaction:", transaction);

    } catch (error) {

        console.error("Simulation Error:", error);

        if (simulationStatus) {
            simulationStatus.textContent =
                "Simulation error: " + error.message;
        }

    } finally {

        simulationRequestInProgress = false;

    }
}

 // START SIMULATION
if (startSimulationBtn) {

    startSimulationBtn.addEventListener("click", function () {

        if (simulationRunning) return;

        simulationRunning = true;

        startSimulationBtn.disabled = true;
        stopSimulationBtn.disabled = false;

        startSimulationBtn.style.opacity = "0.5";
        stopSimulationBtn.style.opacity = "1";

        simulationStatus.textContent =
            "Simulation running — generating transactions...";

        // Generate first transaction immediately
        runSimulationTransaction();

        // Generate another transaction every 3 seconds
        simulationTimer = setInterval(
            runSimulationTransaction,
            3000
        );

    });

}


// STOP SIMULATION
if (stopSimulationBtn) {

    stopSimulationBtn.addEventListener("click", function () {

        simulationRunning = false;

        clearInterval(simulationTimer);
        simulationTimer = null;

        startSimulationBtn.disabled = false;
        stopSimulationBtn.disabled = true;

        startSimulationBtn.style.opacity = "1";
        stopSimulationBtn.style.opacity = "0.5";

        simulationStatus.textContent =
            "Simulation stopped.";

    });

}


// START DASHBOARD
document.addEventListener("DOMContentLoaded", function () {

    initializeCharts();

    updateStatistics();

});
document.getElementById("closeTransactionModal")
    .addEventListener("click", function () {

        document.getElementById("transactionModal").style.display = "none";

    });

document.getElementById("transactionModal")
    .addEventListener("click", function (event) {

        if (event.target === this) {
            this.style.display = "none";
        }

    });

// CUSTOMER LOGIN
const customerLoginBtn = document.getElementById("customerLoginBtn");

if (customerLoginBtn) {

    customerLoginBtn.addEventListener("click", async function (event) {

        event.preventDefault();

        const username = document.getElementById("username").value.trim();
        const password = document.getElementById("password").value;

        if (!username || !password) {
            alert("Please enter username and password.");
            return;
        }

        customerLoginBtn.disabled = true;
        customerLoginBtn.textContent = "Logging in...";

        try {

            const response = await fetch(
                "https://humble-ranger-9383.de.deplexo.com/api/customer/login",
                {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        username: username,
                        password: password
                    })
                }
            );

            const result = await response.json();

            if (!response.ok) {
                throw new Error(result.message || "Login failed.");
            }

            sessionStorage.setItem("customerToken", result.token);
            sessionStorage.setItem("customerAccountID", result.accountID);

            alert("Customer login successful!");

            window.location.href = "customer-dashboard.html";

        } catch (error) {

            console.error("Customer Login Error:", error);
            alert("Login failed: " + error.message);

        } finally {

            customerLoginBtn.disabled = false;
            customerLoginBtn.textContent = "Login";

        }

    });

}
