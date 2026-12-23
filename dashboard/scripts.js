const $ = id => document.getElementById(id);

const colors = [
    "#f87171",
    "#38bdf8",
    "#fbbf24",
    "#a78bfa",
    "#34d399"
];

let demoMode = false;
let demoStartedAt = null;
let demoData = null;
let refreshInProgress = false;


// ==========================================
// 2. HELPER FUNCTIONS
// ==========================================

// Create HTML elements safely using textContent.

function node(tag, text) {

    const element = document.createElement(tag);

    if (text !== undefined && text !== null) {
        element.textContent = String(text);
    }

    return element;
}


// Display key-value information.

function rows(id, items) {

    const element = $(id);

    if (!element) return;

    element.replaceChildren();

    for (const [key, value] of items) {

        const row = node("div");

        row.className = "row";

        row.append(
            node("span", key),
            node("strong", value ?? "—")
        );

        element.append(row);
    }
}


// Safely convert values into numbers.

function safeNumber(value, fallback = 0) {

    const number = Number(value);

    return Number.isFinite(number) ? number : fallback;
}


// ==========================================
// 3. VALIDATE SOURCE IP
// ==========================================

function formatIP(value) {

    if (!value) {
        return "Unidentified";
    }

    const ip = String(value).trim();

    const parts = ip.split(".");

    const validIPv4 =
        parts.length === 4 &&
        parts.every(part =>
            /^\d{1,3}$/.test(part) &&
            Number(part) >= 0 &&
            Number(part) <= 255
        );

    return validIPv4 ? ip : "Unidentified";
}


// ==========================================
// 4. LIVE NETWORK TRAFFIC GRAPH
// ==========================================

function graph(data = []) {

    const canvas = $("traffic");

    if (!canvas) return;

    const ctx = canvas.getContext("2d");

    if (!ctx) return;

    const width = canvas.width;
    const height = canvas.height;

    ctx.clearRect(0, 0, width, height);

    // Handle empty traffic data.

    if (!Array.isArray(data)) {
        data = [];
    }

    const values = data.map(item =>
        safeNumber(item.pps)
    );

    const max = Math.max(1, ...values);

    const px = index =>
        45 + index * (width - 60) /
        Math.max(1, data.length - 1);

    const py = value =>
        height - 25 -
        value / max * (height - 45);

    ctx.font = "12px system-ui";


    // Draw horizontal grid lines.

    for (let i = 0; i <= 4; i++) {

        const y = py(max * i / 4);

        ctx.strokeStyle = "#293b50";
        ctx.lineWidth = 1;

        ctx.beginPath();

        ctx.moveTo(45, y);
        ctx.lineTo(width - 10, y);

        ctx.stroke();

        ctx.fillStyle = "#a9bad0";

        ctx.fillText(
            Math.round(max * i / 4),
            3,
            y + 4
        );
    }


    // Draw network traffic line.

    if (data.length > 0) {

        ctx.strokeStyle = "#55d9c6";
        ctx.lineWidth = 2;

        ctx.beginPath();

        data.forEach((item, index) => {

            const x = px(index);
            const y = py(values[index]);

            if (index === 0) {
                ctx.moveTo(x, y);
            } else {
                ctx.lineTo(x, y);
            }
        });

        ctx.stroke();


        // Draw mitigation markers.

        data.forEach((item, index) => {

            if (item.block) {

                ctx.fillStyle = "#f87171";

                ctx.beginPath();

                ctx.arc(
                    px(index),
                    py(values[index]),
                    5,
                    0,
                    Math.PI * 2
                );

                ctx.fill();
            }
        });


        // Display timestamps.

        ctx.fillStyle = "#a9bad0";

        ctx.fillText(
            String(data[0].time ?? ""),
            45,
            height - 5
        );

        const lastTime = String(
            data[data.length - 1].time ?? ""
        );

        ctx.fillText(
            lastTime,
            width - 90,
            height - 5
        );
    }
}


// ==========================================
// 5. SUMMARY CARDS
// ==========================================

function renderCards(data) {

    const blockedIPs = Array.isArray(data.blocked_ips)
        ? data.blocked_ips
        : [];

    const cards = [

        [
            "Packets captured",
            safeNumber(data.total_packets)
        ],

        [
            "Attack incidents",
            safeNumber(data.incidents)
        ],

        [
            "Unique blocked IPs",
            blockedIPs.length
        ],

        [
            "Successful blocks",
            safeNumber(data.successful_blocks)
        ],

        [
            "Normal windows",
            safeNumber(data.normal_windows)
        ],

        [
            "Anomalous windows",
            safeNumber(data.anomalous_windows)
        ]

    ];

    const container = $("cards");

    if (!container) return;

    container.replaceChildren();

    for (const [label, value] of cards) {

        const card = node("div");

        card.className = "card";

        card.append(
            node("span", label),
            node("strong", value)
        );

        container.append(card);
    }
}


// ==========================================
// 6. ATTACK TYPE DISTRIBUTION
// ==========================================

function renderDistribution(data) {

    const donut = $("donut");
    const legendContainer = $("legend");

    if (!donut || !legendContainer) return;

    const distribution =
        data.distribution &&
        typeof data.distribution === "object" &&
        !Array.isArray(data.distribution)
            ? data.distribution
            : {};

    const total = Object.values(distribution)
        .reduce(
            (sum, value) => sum + Math.max(0, safeNumber(value)),
            0
        );

    let offset = 0;

    const parts = [];

    legendContainer.replaceChildren();

    Object.entries(distribution)
        .forEach(([attack, count], index) => {

            const color = colors[index % colors.length];

            const numericCount = Math.max(
                0,
                safeNumber(count)
            );

            const percentage =
                100 * numericCount / Math.max(1, total);

            const end = offset + percentage;

            if (numericCount > 0) {

                parts.push(
                    `${color} ${offset}% ${end}%`
                );
            }

            offset = end;

            const legend = node(
                "div",
                `${attack}: ${numericCount}`
            );

            legend.style.color = color;

            legendContainer.append(legend);
        });


    // Update donut chart.

    donut.style.background = parts.length

        ? `conic-gradient(${parts.join(",")})`

        : "#304157";

    donut.dataset.total = total;
}


// ==========================================
// 7. CURRENT THREAT LEVEL / RISK SCORE
// ==========================================

function renderRisk(data) {

    const riskElement = $("risk");
    const gauge = $("gauge");
    const severity = $("severity");

    if (!riskElement || !gauge || !severity) return;

    const risk = Math.max(
        0,
        Math.min(100, safeNumber(data.risk_score))
    );

    riskElement.textContent = `${risk}/100`;

    gauge.value = risk;

    severity.textContent =
        data.severity ?? "UNKNOWN";


    // Risk indicator colors.

    if (risk >= 60) {

        riskElement.style.color = "#f87171";

    } else if (risk >= 30) {

        riskElement.style.color = "#fbbf24";

    } else {

        riskElement.style.color = "#34d399";
    }
}


// ==========================================
// 8. NORMAL VS ANOMALOUS TRAFFIC
// ==========================================

function renderTrafficBars(data) {

    const container = $("bars");

    if (!container) return;

    container.replaceChildren();

    const normal = Math.max(
        0,
        safeNumber(data.normal_windows)
    );

    const anomalous = Math.max(
        0,
        safeNumber(data.anomalous_windows)
    );

    const total = Math.max(
        1,
        normal + anomalous
    );

    const values = [

        ["Normal", normal],

        ["Anomalous", anomalous]

    ];

    for (const [label, value] of values) {

        const bar = node("div");

        bar.className = "bar";

        const indicator = node("i");

        indicator.style.display = "block";
        indicator.style.height = "100%";

        indicator.style.width =
            `${100 * value / total}%`;

        indicator.style.background =

            label === "Anomalous"

                ? "#f87171"

                : "#34d399";

        bar.append(indicator);

        container.append(

            node("div", `${label}: ${value}`),

            bar
        );
    }
}


// ==========================================
// 9. LATEST ATTACK DETAILS
// ==========================================

function renderLatestAttack(event) {

    const container = $("latest");

    if (!container) return;

    if (!event) {

        container.textContent =
            "No attack detected yet.";

        return;
    }

    rows("latest", [
        ["Source CTI score", event.source_cti?.score == null ? "Unavailable" : event.source_cti.score + "/100"],
        ["Source local risk", event.source_local_risk ?? "—"],
        ["Source combined risk", event.source_risk ?? "—"],
        ["Decision note", event.decision_note ?? "—"],


        [
            "Detection Time",
            event.time
        ],

        [
            "Source IP",
            formatIP(event.source_ip)
        ],

        [
            "Attack Type",
            event.attack_type
        ],

        [
            "ML Prediction",
            event.ai_status
        ],

        [
            "Anomaly Score",
            event.anomaly_score != null
                ? safeNumber(event.anomaly_score).toFixed(4)
                : "—"
        ],

        [
            "Risk Score",
            event.risk_score
        ],

        [
            "Severity",
            event.severity
        ],

        [
            "Firewall Action",
            event.action
        ],

        [
            "Execution Status",
            event.execution
        ],

        [
            "Block Duration",
            event.duration != null
                ? `${event.duration} seconds`
                : "Not reported"
        ]

    ]);
}


// ==========================================
// 10. RECENT ATTACK HISTORY
// ==========================================

function renderAttackHistory(events = []) {

    const container = $("events");

    if (!container) return;

    container.replaceChildren();

    if (!Array.isArray(events)) {
        events = [];
    }

    for (const event of events) {

        const row = node("tr");

        // Explicit field mapping prevents
        // timestamps from appearing in the IP column.

        row.append(

            node("td", event.time ?? "—"),

            node("td", formatIP(event.source_ip)),

            node("td", event.attack_type ?? "Unknown"),

            node("td", event.risk_score ?? "—"),

            node("td", event.action ?? "—"),

            node("td", event.execution ?? "—")

        );

        container.append(row);
    }


    // Display message when no attack events exist.

    if (events.length === 0) {

        const row = node("tr");

        const cell = node(
            "td",
            "No attack events recorded."
        );

        cell.colSpan = 6;

        row.append(cell);

        container.append(row);
    }
}


// ==========================================
// 11. CURRENTLY BLOCKED IP ADDRESSES
// ==========================================

function renderBlockedIPs(blocks, age) {

    const container = $("blocks");

    if (!container) return;

    container.replaceChildren();


    // Blocklist unavailable.

    if (blocks == null) {

        container.textContent =
            "Actual blocklist unavailable / simulation mode";

        return;
    }


    // No blocked IP addresses.

    if (!Array.isArray(blocks) || blocks.length === 0) {

        container.textContent =
            "No active blocked IP addresses.";

        return;
    }


    // Display active blocked addresses.

    for (const block of blocks) {

        const remaining = block.remaining == null

            ? "Not reported"

            : Math.max(
                0,
                Math.ceil(
                    safeNumber(block.remaining) - age
                )
            ) + "s (estimated)";

        const row = node("div");

        row.className = "row";

        row.append(

            node("strong", formatIP(block.ip)),

            node(
                "span",

                `${block.kind ?? "Block"} · ` +

                `${block.attack ?? "Unknown"} · ` +

                `${block.blocked_at ?? "Unknown time"} · ` +

                `${remaining}`
            )

        );

        container.append(row);
    }
}


// ==========================================
// 12. FIREWALL SYSTEM STATUS
// ==========================================

function renderSystem(data, age) {

    const updated = safeNumber(data.updated);

    const lastUpdate = updated > 0

        ? new Date(updated * 1000).toLocaleTimeString()

        : "Unavailable";

    rows("system", [

        [
            "Detector heartbeat",
            demoMode
                ? "Simulated"
                : age < 18
                    ? "Receiving data"
                    : "Stale"
        ],

        [
            "ML Model",
            "Isolation Forest"
        ],

        [
            "Firewall Engine",
            "nftables"
        ],

        [
            "Operating System",
            "Ubuntu"
        ],

        [
            "Enforcement",
            data.mode ?? "Unknown"
        ],

        [
            "Dashboard Mode",
            demoMode ? "Demo Mode" : "Live Mode"
        ],

        [
            "Last Update",
            lastUpdate
        ]

    ]);
}


// ==========================================
// 13. MAIN DASHBOARD RENDER FUNCTION
// ==========================================

let lastCTIData = {};
function renderCTI(data) {
    const info = data.cti ?? {};
    lastCTIData = info;
    const state = info.state ?? "waiting";
    const names = {waiting:"Waiting for detector",disabled:"Not configured",
        ready: info.last_success ? "API available" : "Ready · no successful lookup yet",
        backoff:"Paused · API error", "daily-budget":"Daily budget reached"};
    $("ctiState").textContent = demoMode ? "Demo · sample data" : (names[state] ?? state);
    $("ctiState").dataset.state = demoMode ? "demo" : state;
    const metrics = [
        ["API requests (session/day)", info.requests_today ?? "—"],
        ["Local daily budget", info.daily_limit ?? "—"],
        ["Cached IPs", info.cached_ips ?? "—"],
        ["Pending lookups", info.pending ?? "—"],
        ["Lookup errors", info.errors ?? "—"],
        ["Last successful lookup", info.last_success ? new Date(info.last_success*1000).toLocaleTimeString() : "—"]
    ];
    $("ctiMetrics").replaceChildren(...metrics.map(([label, value]) => {
        const card = node("div");
        card.className = "cti-metric";
        card.append(node("span", label), node("strong", value));
        return card;
    }));
    $("ctiMessage").textContent = info.last_error
        ? "Last lookup error: " + info.last_error + ". Local detection continues."
        : demoMode ? "Demo values are illustrative, not live reputation."
        : "Only locally suspicious public IPv4s are queried. Missing or pending CTI is not a clean verdict.";
    renderCTIRows();
}
function renderCTIRows() {
    const q = $("ctiFilter").value.trim().toLowerCase();
    const records = (lastCTIData.sources ?? []).filter(r =>
        (String(r.ip) + " " + String(r.status)).toLowerCase().includes(q));
    const body = $("ctiRows");
    body.replaceChildren();
    for (const r of records) {
        const tr = node("tr");
        const score = r.score == null ? "Unavailable" : r.score + "/100";
        [formatIP(r.ip),r.status,score,r.reports ?? "—",r.local_risk,
            "+" + (r.bonus ?? 0),r.combined_risk].forEach(value => tr.append(node("td",value ?? "—")));
        body.append(tr);
    }
    if (!records.length) {
        const tr = node("tr"), td = node("td", "No matching suspicious sources in the current window.");
        td.colSpan = 7;
        tr.append(td);
        body.append(tr);
    }
}
$("ctiFilter").addEventListener("input", renderCTIRows);

function render(data) {

    if (!data || typeof data !== "object") {
        console.error("Invalid dashboard data received.");
        return;
    }

    const updated = safeNumber(data.updated);

    const age = Math.max(
        0,
        updated > 0
            ? Date.now() / 1000 - updated
            : Infinity
    );


    // Update connection status.

    $("status").textContent = demoMode

        ? "● DEMO MODE"

        : age < 18

            ? "● LIVE"

            : "● STALE DATA";


    // Update dashboard mode.

    $("mode").textContent =
        data.mode ?? "Unknown";

    $("demoNotice").hidden = !demoMode;


    // Render dashboard components.

    renderCards(data);
    renderCTI(demoMode ? {...data, cti:{state:"ready",requests_today:24,daily_limit:900,
        cached_ips:18,pending:1,errors:0,last_success:Date.now()/1000,
        sources:[{ip:"198.51.100.10",status:"cached",score:94,reports:12,local_risk:40,bonus:25,combined_risk:65},
                 {ip:"203.0.113.20",status:"pending",score:null,local_risk:25,bonus:0,combined_risk:25}]
    }} : data);

    graph(data.traffic ?? []);

    renderDistribution(data);

    renderRisk(data);

    renderTrafficBars(data);

    renderLatestAttack(data.latest_event);

    renderAttackHistory(data.events ?? []);

    renderBlockedIPs(data.active_blocks, age);

    renderSystem(data, age);
}


// ==========================================
// 14. DEMONSTRATION DATA
// ==========================================

function getDemoData() {

    const now = Date.now() / 1000;


    // Initialize demonstration data.

    if (!demoData) {

        const events = [

            {
                time: new Date().toLocaleTimeString(),
                source_ip: "192.0.2.21",
                attack_type: "Slowloris",
                ai_status: "ANOMALY",
                anomaly_score: -0.182,
                risk_score: 85,
                severity: "HIGH",
                action: "BLOCK",
                execution: "Simulated success",
                duration: 60
            },

            {
                time: new Date(
                    Date.now() - 25000
                ).toLocaleTimeString(),

                source_ip: "192.0.2.22",
                attack_type: "Port Scan",
                ai_status: "ANOMALY",
                anomaly_score: -0.214,
                risk_score: 90,
                severity: "HIGH",
                action: "BLOCK",
                execution: "Simulated success",
                duration: 60
            },

            {
                time: new Date(
                    Date.now() - 90000
                ).toLocaleTimeString(),

                source_ip: "192.0.2.23",
                attack_type: "DoS",
                ai_status: "ANOMALY",
                anomaly_score: -0.265,
                risk_score: 95,
                severity: "CRITICAL",
                action: "BLOCK",
                execution: "Simulated success",
                duration: 60
            },

            {
                time: new Date(
                    Date.now() - 120000
                ).toLocaleTimeString(),

                source_ip: "192.0.2.24",
                attack_type: "Unknown Anomaly",
                ai_status: "ANOMALY",
                anomaly_score: -0.09,
                risk_score: 45,
                severity: "MEDIUM",
                action: "MONITOR",
                execution: "Simulated monitoring"
            }

        ];


        // Initial dashboard demonstration values.

        demoData = {

            mode: "DEMO — Sample Data",

            updated: now,

            total_packets: 42560,

            incidents: 18,

            blocked_ips: [
                "192.0.2.21",
                "192.0.2.22",
                "192.0.2.23"
            ],

            successful_blocks: 12,

            normal_windows: 64,

            anomalous_windows: 26,

            total_windows: 90,

            risk_score: 85,

            severity: "HIGH",

            distribution: {
                "Slowloris": 5,
                "Port Scan": 7,
                "DoS": 4,
                "Unknown Anomaly": 2
            },

            latest_event: events[0],

            events: events,

            active_blocks: [],

            traffic: Array.from(
                { length: 60 },

                (_, index) => ({

                    time: new Date(
                        Date.now() -
                        (59 - index) * 5000
                    ).toLocaleTimeString(),

                    pps: Math.floor(
                        50 + Math.random() * 180
                    ),

                    block:
                        index === 20 ||
                        index === 40

                })
            )
        };
    }


    // Update simulated traffic graph.

    const pps = Math.floor(
        50 + Math.random() * 180
    );

    demoData.traffic.push({

        time: new Date().toLocaleTimeString(),

        pps: pps,

        block: false

    });

    demoData.traffic =
        demoData.traffic.slice(-60);


    // Update simulated packet count.

    demoData.total_packets += pps * 2;

    demoData.updated = now;


    // Calculate simulated block countdown.

    const elapsed = Math.floor(
        now - demoStartedAt
    );

    demoData.active_blocks = [

        {
            ip: "192.0.2.21",
            kind: "Simulated temporary block",
            attack: "Slowloris",
            blocked_at: demoData.events[0].time,
            remaining: Math.max(0, 60 - elapsed)
        },

        {
            ip: "192.0.2.22",
            kind: "Simulated temporary block",
            attack: "Port Scan",
            blocked_at: demoData.events[1].time,
            remaining: Math.max(0, 35 - elapsed)
        }

    ].filter(block => block.remaining > 0);


    return demoData;
}


// ==========================================
// 15. DEMO MODE SWITCH
// ==========================================

function toggleDemo() {

    demoMode = !demoMode;


    // Initialize demonstration mode.

    if (demoMode) {

        demoStartedAt = Date.now() / 1000;

        demoData = null;
    }


    // Update button text.

    $("demoBtn").textContent = demoMode

        ? "Switch to Live Mode"

        : "Enable Demo Mode";


    // Update demonstration notification.

    $("demoNotice").hidden = !demoMode;


    // Refresh dashboard immediately.

    refresh();
}


// ==========================================
// 16. FETCH LIVE FIREWALL DATA
// ==========================================

async function refresh() {


    // Display simulated data in Demo Mode.

    if (demoMode) {

        render(getDemoData());

        return;
    }


    // Prevent overlapping live requests.

    if (refreshInProgress) {
        return;
    }

    refreshInProgress = true;


    try {

        const response = await fetch(
            "stats.json",
            {
                cache: "no-store"
            }
        );


        // Check server response.

        if (!response.ok) {

            throw new Error(
                `Firewall data unavailable: HTTP ${response.status}`
            );
        }


        // Convert JSON response into JavaScript data.

        const data = await response.json();


        // Render only if Live Mode is still active.

        if (!demoMode) {

            render(data);
        }

    } catch (error) {


        // Update connection status.

        if (!demoMode) {

            $("status").textContent =
                "● WAITING / DISCONNECTED";
        }


        console.error(
            "Dashboard error:",
            error
        );

    } finally {

        refreshInProgress = false;
    }
}


// ==========================================
// 17. START DASHBOARD
// ==========================================


// Initial dashboard refresh.

refresh();


// Automatically refresh every 2 seconds.

setInterval(refresh, 2000);
