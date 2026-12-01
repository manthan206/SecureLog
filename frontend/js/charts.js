
let activityChart;
let severityChart;

function updateCharts(logs, alerts) {

    const statusCounts = {};

    logs.forEach(log => {
        const status = String(log.status_code);
        statusCounts[status] = (statusCounts[status] || 0) + 1;
    });

    const activityLabels = Object.keys(statusCounts).sort();
    const activityValues = activityLabels.map(
        label => statusCounts[label]
    );

    if (activityChart) {
        activityChart.destroy();
    }

    activityChart = new Chart(
        document.getElementById("activityChart"),
        {
            type: "bar",
            data: {
                labels: activityLabels,
                datasets: [{
                    label: "Requests",
                    data: activityValues,
                    backgroundColor: "#38bdf8",
                    borderRadius: 6
                }]
            },
            options: {
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    x: {
                        ticks: { color: "#91a0b8" },
                        grid: { display: false }
                    },
                    y: {
                        beginAtZero: true,
                        ticks: { color: "#91a0b8" },
                        grid: { color: "#243249" }
                    }
                }
            }
        }
    );

    const severityLevels = ["Critical", "High", "Medium", "Low"];

    const severityCounts = severityLevels.map(level =>
        alerts.filter(alert => alert.severity === level).length
    );

    if (severityChart) {
        severityChart.destroy();
    }

    severityChart = new Chart(
        document.getElementById("severityChart"),
        {
            type: "doughnut",
            data: {
                labels: severityLevels,
                datasets: [{
                    data: severityCounts,
                    backgroundColor: [
                        "#ef4444",
                        "#f97316",
                        "#eab308",
                        "#22c55e"
                    ],
                    borderWidth: 0
                }]
            },
            options: {
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: {
                            color: "#cbd5e1",
                            padding: 18
                        }
                    }
                }
            }
        }
    );
}
