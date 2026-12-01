
const API_BASE = "http://127.0.0.1:8000";

async function loadDashboard() {

    try {
        const [logsResponse, alertsResponse] = await Promise.all([
            fetch(`${API_BASE}/api/logs`),
            fetch(`${API_BASE}/api/alerts`)
        ]);

        if (!logsResponse.ok || !alertsResponse.ok) {
            throw new Error("Unable to load dashboard data.");
        }

        const logs = await logsResponse.json();
        const alerts = await alertsResponse.json();

        document.getElementById("totalLogs").textContent = logs.length;

        document.getElementById("totalThreats").textContent =
            alerts.length;

        document.getElementById("criticalAlerts").textContent =
            alerts.filter(alert => alert.severity === "Critical").length;

        const uniqueIPs = new Set(logs.map(log => log.source_ip));

        document.getElementById("uniqueIPs").textContent =
            uniqueIPs.size;

        document.getElementById("alertCount").textContent =
            `${alerts.length} alerts`;

        displayAlerts(alerts);
        displayLogs(logs);

        updateCharts(logs, alerts);

        await loadMLAlerts();

    } catch (error) {
        console.error(error);
        document.getElementById("uploadMessage").textContent =
            "Unable to connect to SecureLog backend. Check the API server.";
    }
}


function displayAlerts(alerts) {

    const table = document.getElementById("alertsTable");

    if (alerts.length === 0) {
        table.innerHTML = `
            <tr><td colspan="5">No security alerts found.</td></tr>
        `;
        return;
    }

    table.innerHTML = alerts.map(alert => `
        <tr>
            <td>${escapeHTML(alert.source_ip)}</td>
            <td>${escapeHTML(alert.threat_type)}</td>
            <td>
                <span class="severity ${escapeHTML(alert.severity)}">
                    ${escapeHTML(alert.severity)}
                </span>
            </td>
            <td>${escapeHTML(alert.description)}</td>
            <td>${escapeHTML(new Date(alert.detected_at).toLocaleString())}</td>
        </tr>
    `).join("");
}


function displayLogs(logs) {

    const table = document.getElementById("logsTable");

    const recentLogs = logs.slice(0, 10);

    if (recentLogs.length === 0) {
        table.innerHTML = `
            <tr><td colspan="5">No log records found.</td></tr>
        `;
        return;
    }

    table.innerHTML = recentLogs.map(log => `
        <tr>
            <td>${escapeHTML(log.source_ip)}</td>
            <td>${escapeHTML(log.method)}</td>
            <td>${escapeHTML(log.endpoint)}</td>
            <td>${escapeHTML(log.status_code)}</td>
            <td>${escapeHTML(new Date(log.timestamp).toLocaleString())}</td>
        </tr>
    `).join("");
}


// Prevent log values from being interpreted as HTML.
function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}


async function runDetection() {

    try {
        const response = await fetch(
            `${API_BASE}/api/detect-threats`,
            { method: "POST" }
        );

        if (!response.ok) {
            throw new Error("Threat detection failed.");
        }

        const result = await response.json();

        alert(
            `Threat detection completed!\n\n` +
            `Events analyzed: ${result.total_events_analyzed}\n` +
            `Alerts generated: ${result.total_alerts}`
        );

        await loadDashboard();

    } catch (error) {
        alert(error.message);
    }
}


async function uploadLogs() {

    const fileInput = document.getElementById("logFile");
    const message = document.getElementById("uploadMessage");

    if (!fileInput.files.length) {
        message.textContent = "Please select a .log file first.";
        return;
    }

    const file = fileInput.files[0];

    if (!file.name.toLowerCase().endsWith(".log")) {
        message.textContent = "Only .log files are accepted.";
        return;
    }

    const formData = new FormData();
    formData.append("file", file);

    try {
        const response = await fetch(
            `${API_BASE}/api/upload-logs`,
            {
                method: "POST",
                body: formData
            }
        );

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.detail || "Upload failed.");
        }

        message.textContent =
            `${result.total_events} events uploaded successfully. ` +
            `Invalid lines: ${result.invalid_lines}`;

        fileInput.value = "";

        await loadDashboard();

    } catch (error) {
        message.textContent = error.message;
    }
}


document.addEventListener("DOMContentLoaded", loadDashboard);

async function loadMLAlerts() {

    const table = document.getElementById("mlAlertsTable");

    try {
        const response = await fetch(`${API_BASE}/api/ml-alerts`);

        if (!response.ok) {
            throw new Error("Unable to load ML alerts.");
        }

        const alerts = await response.json();

        if (alerts.length === 0) {
            table.innerHTML = `
                <tr>
                    <td colspan="5">No anomalies currently stored.</td>
                </tr>
            `;
            return;
        }

        table.innerHTML = alerts.map(alert => {

            const features = JSON.parse(alert.features);

            return `
                <tr>
                    <td>${escapeHTML(alert.source_ip)}</td>
                    <td>${escapeHTML(alert.anomaly_score)}</td>
                    <td>${escapeHTML(features.total_requests)}</td>
                    <td>${escapeHTML(features.unique_endpoints)}</td>
                    <td>${escapeHTML(features.failed_requests)}</td>
                </tr>
            `;
        }).join("");

    } catch (error) {
        console.error(error);
        table.innerHTML = `
            <tr><td colspan="5">Unable to load ML alerts.</td></tr>
        `;
    }
}


async function runMLAnalysis() {

    try {
        const response = await fetch(
            `${API_BASE}/api/run-ml-analysis`,
            { method: "POST" }
        );

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.detail || "ML analysis failed.");
        }

        alert(
            `ML analysis completed!\n\n` +
            `IPs analyzed: ${result.total_ips_analyzed}\n` +
            `Anomalies found: ${result.total_anomalies}`
        );

        await loadMLAlerts();

    } catch (error) {
        alert(error.message);
    }
}


function downloadReport() {
    window.open(`${API_BASE}/api/generate-report`, "_blank");
}
