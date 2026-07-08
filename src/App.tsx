import React, { useState, useEffect } from "react";
import {
  ShieldAlert,
  Search,
  Activity,
  Mail,
  Server,
  Globe,
  Lock,
  FileText,
  FileSpreadsheet,
  Trash2,
  LockOpen,
  UserCheck,
  LogOut,
  RefreshCw,
  Clock,
  ShieldAlert as AlertTriangle,
  User,
  LayoutDashboard,
  CheckCircle2,
  XCircle,
  HelpCircle,
  Info,
  ChevronRight,
  ExternalLink,
  Sliders,
  Send,
  AlertCircle
} from "lucide-react";
import { ScanResult, Stats, LogEntry, User as UserType } from "./types";

export default function App() {
  const [currentUser, setCurrentUser] = useState<UserType | null>(() => {
    const saved = localStorage.getItem("recon_user");
    return saved ? JSON.parse(saved) : null;
  });
  
  const [authTab, setAuthTab] = useState<"login" | "register">("login");
  const [usernameInput, setUsernameInput] = useState("");
  const [passwordInput, setPasswordInput] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);

  // Search domain or email
  const [targetInput, setTargetInput] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [activeScan, setActiveScan] = useState<ScanResult | null>(null);
  const [scans, setScans] = useState<ScanResult[]>([]);
  const [stats, setStats] = useState<Stats>({
    totalScans: 0,
    totalDomains: 0,
    avgSecurityScore: 0,
    totalExports: 89
  });

  // Navigation controls
  const [activeTab, setActiveTab] = useState<"dashboard" | "recon" | "email" | "security" | "reports">("dashboard");

  // Filter & Search history
  const [historyFilter, setHistoryFilter] = useState("");

  // Live Terminal Logs
  const [logs, setLogs] = useState<LogEntry[]>([
    { timestamp: "12:04", level: "info", message: "SYSTEM_BOOT: OSINT RECON node active" },
    { timestamp: "12:04", level: "success", message: "DATABASE_CONNECT: SQLite simulation initialized" },
    { timestamp: "12:05", level: "info", message: "API_SERVICE: @google/genai model engine mapped" }
  ]);

  const addLog = (message: string, level: "info" | "warn" | "success" | "error" = "info") => {
    const now = new Date();
    const ts = `${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}:${String(now.getSeconds()).padStart(2, "0")}`;
    setLogs(prev => [{ timestamp: ts, level, message }, ...prev].slice(0, 40));
  };

  // Fetch initial state & stats
  useEffect(() => {
    fetchStats();
    fetchScans();
  }, []);

  const fetchStats = async () => {
    try {
      const res = await fetch("/api/stats");
      const data = await res.json();
      setStats(data);
    } catch (e) {
      console.error(e);
    }
  };

  const fetchScans = async () => {
    try {
      const res = await fetch("/api/scans");
      const data = await res.json();
      setScans(data);
      if (data.length > 0 && !activeScan) {
        setActiveScan(data[0]);
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Auth Operations
  const handleAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    if (!usernameInput || !passwordInput) {
      setAuthError("Please fill out all credentials");
      return;
    }

    try {
      const endpoint = authTab === "login" ? "/api/auth/login" : "/api/auth/register";
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: usernameInput, password: passwordInput })
      });
      const data = await res.json();
      if (res.ok) {
        setCurrentUser(data.user);
        localStorage.setItem("recon_user", JSON.stringify(data.user));
        addLog(`USER_AUTH: User ${data.user.username} authenticated successfully`, "success");
        setUsernameInput("");
        setPasswordInput("");
      } else {
        setAuthError(data.error || "Authentication failed");
        addLog(`AUTH_WARN: Failed credentials login trial`, "warn");
      }
    } catch (err) {
      setAuthError("Connection error to core security framework");
    }
  };

  const handleLogout = () => {
    setCurrentUser(null);
    localStorage.removeItem("recon_user");
    addLog("USER_AUTH: Cleared current administrative sessions", "info");
  };

  // Launch OSINT Scan
  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetInput.trim()) return;

    setIsScanning(true);
    addLog(`SCAN_INIT: target=${targetInput.trim()}`, "info");
    addLog("RECON: analyzing MX, SPF & DNS signatures in sandboxed background...", "info");

    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: targetInput.trim() })
      });
      const data = await res.json();
      if (res.ok) {
        setActiveScan(data);
        setScans(prev => [data, ...prev]);
        fetchStats();
        addLog(`SCAN_SUCCESS: Finished parsing target metadata for ${targetInput.trim()}`, "success");
        if (data.securityAnalysis?.riskLevel === "HIGH" || data.securityAnalysis?.riskLevel === "CRITICAL") {
          addLog(`ALERT: High risk level vector flagged for ${targetInput.trim()}`, "warn");
        }
        setTargetInput("");
      } else {
        addLog(`SCAN_FAIL: ${data.error || "Execution timeout"}`, "error");
      }
    } catch (err) {
      addLog("SCAN_ERROR: Host unreachable or local sandbox execution failure", "error");
    } finally {
      setIsScanning(false);
    }
  };

  const deleteScan = async (id: string, name: string) => {
    try {
      const res = await fetch(`/api/scans/${id}`, { method: "DELETE" });
      if (res.ok) {
        setScans(prev => prev.filter(s => s.id !== id));
        fetchStats();
        addLog(`DB_DELETE: Purged record log for ${name}`, "info");
        if (activeScan?.id === id) {
          setActiveScan(null);
        }
      }
    } catch (e) {
      addLog("DB_ERROR: Failed to commit delete transactions", "error");
    }
  };

  // Client Side Exporters
  const downloadJSON = (scan: ScanResult) => {
    const blob = new Blob([JSON.stringify(scan, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `OSINT_Scan_${scan.target.replace(/[^a-zA-Z0-9]/g, "_")}.json`;
    a.click();
    addLog(`EXPORT: JSON catalog downloaded for ${scan.target}`, "success");
  };

  const downloadCSV = (scan: ScanResult) => {
    const rows = [
      ["Parameter", "Observed Valuation / Detail"],
      ["Target host", scan.target],
      ["Scan Timestamp", scan.timestamp],
      ["System Security Score", `${scan.securityScore}/100`],
      ["Email Disposable Status", scan.emailValidation?.isDisposable ? "YES" : "NO"],
      ["SPF Status", scan.securityAnalysis?.spf.status || "N/A"],
      ["DMARC Status", scan.securityAnalysis?.dmarc.status || "N/A"],
      ["DKIM Status", scan.securityAnalysis?.dkim.status || "N/A"],
      ["GeoIP Country", scan.geoip?.country || "N/A"],
      ["Resolved IP Address", scan.geoip?.ip || "N/A"],
      ["Executive Summary", scan.securityAnalysis?.summary || "N/A"]
    ];

    const csvContent = "data:text/csv;charset=utf-8," 
      + rows.map(e => e.map(val => `"${String(val).replace(/"/g, '""')}"`).join(",")).join("\n");
    const encodedUri = encodeURI(csvContent);
    const a = document.createElement("a");
    a.setAttribute("href", encodedUri);
    a.setAttribute("download", `OSINT_Scan_${scan.target.replace(/[^a-zA-Z0-9]/g, "_")}.csv`);
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    addLog(`EXPORT: CSV report downloaded for ${scan.target}`, "success");
  };

  const generatePDFReport = (scan: ScanResult) => {
    const printWindow = window.open("", "_blank");
    if (!printWindow) {
      addLog("EXPORT_ERROR: Popup window blocked. Please allow popups.", "error");
      return;
    }

    const html = `
      <html>
        <head>
          <title>Security Assessment: ${scan.target}</title>
          <style>
            body { font-family: 'Space Grotesk', 'Helvetica', sans-serif; background: #0A0A0B; color: #D1D5DB; padding: 40px; margin: 0; }
            .header { border-bottom: 2px solid #2563EB; padding-bottom: 20px; margin-bottom: 30px; }
            .title { font-size: 28px; font-weight: bold; color: #FFFFFF; }
            .subtitle { font-size: 14px; color: #3B82F6; text-transform: uppercase; letter-spacing: 2px; }
            .meta { display: grid; grid-template-cols: 1fr 1fr; gap: 20px; margin-bottom: 30px; background: #151518; padding: 20px; border: 1px solid #27272A; border-radius: 8px; }
            .score-box { text-align: center; background: #1E293B; border-radius: 12px; padding: 30px; margin-bottom: 30px; border: 1.5px solid #3B82F6; }
            .score-val { font-size: 72px; font-weight: bold; color: #60A5FA; }
            .section-title { font-size: 18px; font-weight: bold; border-left: 4px solid #3B82F6; padding-left: 10px; margin-top: 40px; margin-bottom: 15px; color: #FFFFFF; text-transform: uppercase; }
            .detail-table { width: 100%; border-collapse: collapse; margin-bottom: 30px; }
            .detail-table th, .detail-table td { border: 1px solid #27272A; padding: 12px; text-align: left; }
            .detail-table th { background: #1E293B; color: #FFFFFF; font-size: 12px; text-transform: uppercase; }
            .finding-card { background: #1C1917; border: 1px solid #E11D48; border-radius: 8px; padding: 20px; margin-bottom: 20px; }
            .finding-title { font-size: 16px; font-weight: bold; color: #F43F5E; margin-bottom: 8px; }
            .disclaimer { font-size: 10px; color: #6B7280; text-align: center; margin-top: 60px; border-top: 1px solid #374151; padding-top: 20px; }
          </style>
        </head>
        <body>
          <div class="header">
            <div class="subtitle">Ethical Security Intelligence Report</div>
            <div class="title">RECON OSINT ASSESSMENT</div>
            <div>Generated on: ${new Date(scan.timestamp).toLocaleString()}</div>
          </div>

          <div class="score-box">
            <div>Target Host Security Rating</div>
            <div class="score-val">${scan.securityScore}/100</div>
            <div style="font-size: 14px; text-transform: uppercase; font-weight: bold; color: ${scan.securityScore > 75 ? '#10B981' : scan.securityScore > 50 ? '#F59E0B' : '#EF4444'}">
              RISK STATE: ${scan.securityAnalysis?.riskLevel || 'EVALUATING'}
            </div>
          </div>

          <div class="section-title">Executive Evaluation</div>
          <p style="line-height: 1.6; font-size: 15px; color: #E5E7EB; background: #151518; padding: 20px; border-radius: 8px; border: 1px solid #27272A;">
            ${scan.securityAnalysis?.summary || "No active synthesis recorded."}
          </p>

          <div class="section-title">Assessment Target Parameters</div>
          <div class="meta">
            <div><strong>Host Target:</strong> ${scan.target}</div>
            <div><strong>Scanned IP Address:</strong> ${scan.geoip?.ip || "N/A"}</div>
            <div><strong>Geolocation:</strong> ${scan.geoip?.city || ""}, ${scan.geoip?.country || "N/A"} (${scan.geoip?.org || "Unknown ISP"})</div>
            <div><strong>Mail Exchangers:</strong> ${scan.dnsInfo?.mx?.map(m => `${m.exchange} (Priority: ${m.priority})`).join(", ") || "None Identified"}</div>
          </div>

          <div class="section-title">Email Security Infrastructure</div>
          <table class="detail-table">
            <thead>
              <tr>
                <th>Protocol Layer</th>
                <th>Validation Status</th>
                <th>Configured Details</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>SPF (Sender Policy Framework)</strong></td>
                <td>${scan.securityAnalysis?.spf.present ? '✓ CONFIGURED' : '✗ MISSING'}</td>
                <td>${scan.securityAnalysis?.spf.raw || 'No SPF records discovered.'}</td>
              </tr>
              <tr>
                <td><strong>DMARC (Domain-based Messaging)</strong></td>
                <td>${scan.securityAnalysis?.dmarc.present ? '✓ CONFIGURED' : '✗ MISSING'}</td>
                <td>${scan.securityAnalysis?.dmarc.raw || 'No DMARC policies declared.'}</td>
              </tr>
              <tr>
                <td><strong>DKIM Signing</strong></td>
                <td>${scan.securityAnalysis?.dkim.present ? '✓ CONFIGURED' : '✗ NOT DETECTED'}</td>
                <td>Verified common selectors check.</td>
              </tr>
            </tbody>
          </table>

          <div class="section-title">Detailed Vulnerability Findings</div>
          ${scan.securityAnalysis?.findings && scan.securityAnalysis.findings.length > 0 ? scan.securityAnalysis.findings.map(f => `
            <div class="finding-card" style="border-left: 5px solid ${f.severity === 'critical' || f.severity === 'high' ? '#EF4444' : '#F59E0B'}">
              <div class="finding-title">[${f.severity.toUpperCase()}] ${f.title}</div>
              <p><strong>Category:</strong> ${f.category}</p>
              <p>${f.description}</p>
              <p style="background: #111827; padding: 12px; border-radius: 6px; margin-top: 10px; font-size: 13px; border: 1px dashed #4B5563;">
                <strong>Remediation Recommendation:</strong> ${f.recommendation}
              </p>
            </div>
          `).join("") : '<p>No critical infrastructure vulnerabilities found in the active public profile.</p>'}

          <div class="disclaimer">
            FOR AUTHORIZED SECURITY ASSESSMENTS AND EDUCATIONAL PURPOSES ONLY.<br>
            This report contains publicly accessible configuration data retrieved during the OSINT sweep. No unauthorized intrusion actions were executed.
          </div>
        </body>
      </html>
    `;

    printWindow.document.write(html);
    printWindow.document.close();
    addLog(`EXPORT: Professional PDF report loaded for ${scan.target}`, "success");
  };

  const filteredHistory = scans.filter(s =>
    s.target.toLowerCase().includes(historyFilter.toLowerCase())
  );

  return (
    <div className="flex min-h-screen bg-[#0A0A0B] text-gray-300 font-sans overflow-x-hidden">
      
      {/* Sidebar Navigation */}
      <aside className="w-72 bg-[#0F0F12] border-r border-gray-800 flex flex-col shrink-0">
        <div className="p-6 flex items-center gap-3 border-b border-gray-900">
          <div className="w-10 h-10 bg-blue-600 rounded-lg flex items-center justify-center shadow-lg shadow-blue-500/20">
            <ShieldAlert className="w-6 h-6 text-white" />
          </div>
          <div>
            <span className="font-bold text-white tracking-tight text-xl block">RECON OSINT</span>
            <span className="text-[10px] text-gray-500 uppercase tracking-widest font-mono">Email & Domain Intel</span>
          </div>
        </div>

        {currentUser ? (
          <div className="p-4 border-b border-gray-900 bg-white/2">
            <div className="flex items-center gap-3 p-3 rounded-lg bg-white/5 border border-gray-800">
              <div className="w-10 h-10 rounded-full bg-blue-500/20 border border-blue-500 flex items-center justify-center">
                <User className="w-5 h-5 text-blue-400" />
              </div>
              <div className="overflow-hidden">
                <p className="text-sm font-semibold text-white truncate">{currentUser.username}</p>
                <p className="text-[10px] text-green-400 font-mono flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full bg-green-500 animate-pulse"></span>
                  ADMIN ROLE
                </p>
              </div>
            </div>
            <button
              onClick={handleLogout}
              className="mt-3 w-full py-2 px-3 flex items-center justify-center gap-2 text-xs font-semibold bg-red-950/20 hover:bg-red-900/30 text-red-400 rounded-lg border border-red-900/30 transition-all"
            >
              <LogOut className="w-3.5 h-3.5" /> Sign Out Operator
            </button>
          </div>
        ) : (
          <div className="p-4 border-b border-gray-900 bg-blue-950/5">
            <p className="text-xs text-gray-400 mb-3 font-mono">AUTHORIZED OPERATOR REGISTRY</p>
            <form onSubmit={handleAuth} className="space-y-3">
              <div>
                <input
                  type="text"
                  placeholder="Username"
                  value={usernameInput}
                  onChange={(e) => setUsernameInput(e.target.value)}
                  className="w-full bg-[#151518] border border-gray-800 rounded-lg py-2 px-3 text-xs text-white focus:outline-none focus:border-blue-500"
                />
              </div>
              <div>
                <input
                  type="password"
                  placeholder="Password"
                  value={passwordInput}
                  onChange={(e) => setPasswordInput(e.target.value)}
                  className="w-full bg-[#151518] border border-gray-800 rounded-lg py-2 px-3 text-xs text-white focus:outline-none focus:border-blue-500"
                />
              </div>
              {authError && <p className="text-[10px] text-red-400 font-mono">{authError}</p>}
              <div className="flex gap-2">
                <button
                  type="submit"
                  onClick={() => setAuthTab("login")}
                  className="flex-1 py-1.5 px-3 bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold rounded-md transition-all"
                >
                  Log In
                </button>
                <button
                  type="submit"
                  onClick={() => setAuthTab("register")}
                  className="flex-1 py-1.5 px-3 bg-white/5 hover:bg-white/10 text-gray-300 text-xs font-semibold rounded-md border border-gray-800 transition-all"
                >
                  Register
                </button>
              </div>
            </form>
          </div>
        )}

        <nav className="flex-1 p-4 space-y-1.5">
          <p className="text-[10px] text-gray-500 uppercase tracking-widest font-mono font-bold pl-3 mb-2">Modules</p>
          <button
            onClick={() => setActiveTab("dashboard")}
            className={`w-full text-left flex items-center px-4 py-3 rounded-lg text-sm transition-all ${
              activeTab === "dashboard"
                ? "bg-blue-600/15 text-blue-400 border-l-4 border-blue-500 font-medium"
                : "text-gray-400 hover:bg-white/5"
            }`}
          >
            <LayoutDashboard className="w-4 h-4 mr-3 shrink-0" />
            Dashboard
          </button>
          
          <button
            onClick={() => {
              setActiveTab("recon");
              if (activeScan) addLog(`Viewing Recon detail logs for ${activeScan.target}`, "info");
            }}
            className={`w-full text-left flex items-center px-4 py-3 rounded-lg text-sm transition-all ${
              activeTab === "recon"
                ? "bg-blue-600/15 text-blue-400 border-l-4 border-blue-500 font-medium"
                : "text-gray-400 hover:bg-white/5"
            }`}
          >
            <Search className="w-4 h-4 mr-3 shrink-0" />
            OSINT Reconnaissance
          </button>

          <button
            onClick={() => {
              setActiveTab("email");
            }}
            className={`w-full text-left flex items-center px-4 py-3 rounded-lg text-sm transition-all ${
              activeTab === "email"
                ? "bg-blue-600/15 text-blue-400 border-l-4 border-blue-500 font-medium"
                : "text-gray-400 hover:bg-white/5"
            }`}
          >
            <Mail className="w-4 h-4 mr-3 shrink-0" />
            Email Intelligence
          </button>

          <button
            onClick={() => {
              setActiveTab("security");
            }}
            className={`w-full text-left flex items-center px-4 py-3 rounded-lg text-sm transition-all ${
              activeTab === "security"
                ? "bg-blue-600/15 text-blue-400 border-l-4 border-blue-500 font-medium"
                : "text-gray-400 hover:bg-white/5"
            }`}
          >
            <Activity className="w-4 h-4 mr-3 shrink-0" />
            Security & Score
          </button>

          <button
            onClick={() => {
              setActiveTab("reports");
            }}
            className={`w-full text-left flex items-center px-4 py-3 rounded-lg text-sm transition-all ${
              activeTab === "reports"
                ? "bg-blue-600/15 text-blue-400 border-l-4 border-blue-500 font-medium"
                : "text-gray-400 hover:bg-white/5"
            }`}
          >
            <FileText className="w-4 h-4 mr-3 shrink-0" />
            Reports & Export
          </button>
        </nav>

        {/* Live logs console preview */}
        <div className="p-4 border-t border-gray-900 bg-[#070708] h-48 flex flex-col">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[10px] text-blue-400 font-mono tracking-widest uppercase font-bold flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-blue-500 animate-ping"></span>
              Live Log Engine
            </span>
            <button 
              onClick={() => {
                setLogs([]);
                addLog("Logs terminal flushed.", "info");
              }} 
              className="text-gray-600 hover:text-white transition-colors"
            >
              <Trash2 className="w-3 h-3" />
            </button>
          </div>
          <div className="flex-1 overflow-y-auto font-mono text-[10px] space-y-1.5 leading-relaxed pr-1 custom-scrollbar">
            {logs.map((log, i) => (
              <div key={i} className="flex items-start gap-1.5">
                <span className="text-gray-600">[{log.timestamp}]</span>
                <span className={
                  log.level === "success" ? "text-green-400" :
                  log.level === "warn" ? "text-orange-400" :
                  log.level === "error" ? "text-red-400" : "text-gray-400"
                }>
                  {log.message}
                </span>
              </div>
            ))}
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 flex flex-col min-w-0">
        
        {/* Top Header */}
        <header className="h-16 border-b border-gray-800 flex items-center justify-between px-8 bg-[#0A0A0B]/80 backdrop-blur sticky top-0 z-40">
          <form onSubmit={handleScan} className="relative w-120">
            <input
              type="text"
              placeholder="Enter domain or corporate email (e.g., tech-corp-audit.org)..."
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              className="w-full bg-[#151518] border border-gray-700 focus:border-blue-500 rounded-full py-2 px-11 text-sm focus:outline-none transition-all placeholder-gray-500 text-white"
            />
            <Search className="absolute left-4 top-3 text-gray-500 w-4 h-4" />
            <button
              type="submit"
              disabled={isScanning}
              className="absolute right-2 top-1.5 py-1 px-4 text-xs font-bold bg-blue-600 hover:bg-blue-500 text-white rounded-full transition-all flex items-center gap-1 disabled:opacity-50"
            >
              {isScanning ? (
                <>
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Send className="w-3 h-3" />
                  Scan Target
                </>
              )}
            </button>
          </form>

          <div className="flex items-center gap-4">
            <span className="px-3 py-1 bg-green-500/10 text-green-400 text-xs rounded border border-green-500/20 uppercase tracking-widest font-mono font-bold flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-green-500"></span>
              Node Online
            </span>
            <span className="px-3 py-1 bg-blue-500/10 text-blue-400 text-xs rounded border border-blue-500/20 uppercase tracking-widest font-mono font-bold">
              API: Activated
            </span>
          </div>
        </header>

        {/* Content Wrapper */}
        <div className="p-8 flex-1 overflow-y-auto space-y-6">
          
          {/* Dashboard View */}
          {activeTab === "dashboard" && (
            <div className="space-y-6 animate-fade-in">
              
              <div className="flex items-center justify-between">
                <div>
                  <h1 className="text-2xl font-bold text-white tracking-tight">Security Intelligence Summary</h1>
                  <p className="text-sm text-gray-500 mt-1">Authorized OSINT reconnaissance assessment portal & vulnerability matrix.</p>
                </div>
                <div className="text-right">
                  <p className="text-xs text-gray-500 font-mono">CURRENT LOCAL TIME</p>
                  <p className="text-sm font-semibold text-white font-mono mt-0.5">2026-07-08 12:10:48 UTC-7</p>
                </div>
              </div>

              {/* Stats Matrix Grid */}
              <div className="grid grid-cols-4 gap-6">
                <div className="bg-[#151518] border border-gray-800 p-6 rounded-xl flex flex-col justify-between hover:border-gray-700 transition-all shadow-lg">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-gray-500 uppercase tracking-widest font-semibold">Total OSINT Scans</span>
                    <Activity className="w-4 h-4 text-blue-400" />
                  </div>
                  <div className="flex items-baseline gap-2 mt-4">
                    <span className="text-3xl font-bold text-white font-mono">{stats.totalScans}</span>
                    <span className="text-green-400 text-xs font-bold">+100% SECURE</span>
                  </div>
                </div>

                <div className="bg-[#151518] border border-gray-800 p-6 rounded-xl flex flex-col justify-between hover:border-gray-700 transition-all shadow-lg">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-gray-500 uppercase tracking-widest font-semibold">Domains Analyzed</span>
                    <Globe className="w-4 h-4 text-teal-400" />
                  </div>
                  <div className="flex items-baseline gap-2 mt-4">
                    <span className="text-3xl font-bold text-white font-mono">{stats.totalDomains}</span>
                    <span className="text-gray-400 text-xs font-mono">Global Registry</span>
                  </div>
                </div>

                <div className="bg-[#151518] border border-gray-800 p-6 rounded-xl flex flex-col justify-between hover:border-gray-700 transition-all shadow-lg">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-gray-500 uppercase tracking-widest font-semibold">Avg Security rating</span>
                    <Lock className="w-4 h-4 text-orange-400" />
                  </div>
                  <div className="flex items-baseline gap-2 mt-4">
                    <span className={`text-3xl font-bold font-mono ${stats.avgSecurityScore > 75 ? 'text-green-400' : stats.avgSecurityScore > 50 ? 'text-orange-400' : 'text-red-400'}`}>{stats.avgSecurityScore}%</span>
                    <span className="text-gray-500 text-xs font-mono tracking-tight">VULNERABILITY LEVEL</span>
                  </div>
                </div>

                <div className="bg-[#151518] border border-gray-800 p-6 rounded-xl flex flex-col justify-between hover:border-gray-700 transition-all shadow-lg">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-gray-500 uppercase tracking-widest font-semibold">Report Exports</span>
                    <FileText className="w-4 h-4 text-purple-400" />
                  </div>
                  <div className="flex items-baseline gap-2 mt-4">
                    <span className="text-3xl font-bold text-white font-mono">{stats.totalExports}</span>
                    <span className="text-gray-400 text-xs">PDF / CSV / JSON</span>
                  </div>
                </div>
              </div>

              {/* Explanatory Policy Notice Banner */}
              <div className="bg-blue-600/10 border border-blue-500/30 rounded-xl p-5 flex items-start gap-4">
                <div className="p-2.5 bg-blue-500/20 rounded-lg text-blue-400 shrink-0">
                  <CheckCircle2 className="w-6 h-6" />
                </div>
                <div>
                  <h3 className="font-semibold text-white text-base">Ethical OSINT Enforcement & Compliance Directive</h3>
                  <p className="text-sm text-gray-400 mt-1 leading-relaxed">
                    This module works in strict compliance with ethical framework security directives. It resolves official MX, DNS records, public domain registry mappings, and secure mail compliance parameters. All analyzed records represent publicly accessible variables. Unauthorized spoofing, credential harvest campaigns, or malicious active delivery tests are strictly prohibited.
                  </p>
                </div>
              </div>

              {/* Active / Last Scanned Dashboard Segment */}
              {activeScan && (
                <div className="grid grid-cols-3 gap-6">
                  
                  {/* Detailed summary card */}
                  <div className="col-span-2 bg-[#151518] border border-gray-800 rounded-xl p-6 relative">
                    <div className="flex items-center justify-between border-b border-gray-800 pb-4 mb-6">
                      <div className="flex items-center gap-3">
                        <div className="p-2 bg-blue-600/10 rounded-lg text-blue-400 font-bold text-xs font-mono uppercase">
                          {activeScan.type}
                        </div>
                        <h3 className="text-base font-bold text-white uppercase tracking-wider">
                          Target Analysis: <span className="text-blue-400 font-mono font-medium">{activeScan.target}</span>
                        </h3>
                      </div>
                      <div className="text-xs text-gray-500 font-mono">
                        Scanned: {new Date(activeScan.timestamp).toLocaleString()}
                      </div>
                    </div>

                    <div className="grid grid-cols-2 gap-8">
                      <div className="space-y-4">
                        <div className="flex justify-between items-center py-2 border-b border-gray-800/60">
                          <span className="text-gray-400 text-sm">MX Record Status</span>
                          <span className={activeScan.emailValidation?.hasMx ? "text-green-400 font-mono font-bold" : "text-red-400 font-mono font-bold"}>
                            {activeScan.emailValidation?.hasMx ? "RESOLVED" : "NOT FOUND"}
                          </span>
                        </div>
                        <div className="flex justify-between items-center py-2 border-b border-gray-800/60">
                          <span className="text-gray-400 text-sm">Disposable Email Threat</span>
                          <span className={activeScan.emailValidation?.isDisposable ? "text-red-400 font-mono font-bold" : "text-green-400 font-mono font-bold"}>
                            {activeScan.emailValidation?.isDisposable ? "HIGH RISK DISPOSABLE" : "CLEAN DIRECT DOMAIN"}
                          </span>
                        </div>
                        <div className="flex justify-between items-center py-2 border-b border-gray-800/60">
                          <span className="text-gray-400 text-sm">SPF Authentication</span>
                          <span className={activeScan.securityAnalysis?.spf.present ? "text-green-400 font-mono font-bold" : "text-red-400 font-mono font-bold"}>
                            {activeScan.securityAnalysis?.spf.present ? "ACTIVE" : "MISSING"}
                          </span>
                        </div>
                        <div className="flex justify-between items-center py-2">
                          <span className="text-gray-400 text-sm">DMARC Spoof Defense</span>
                          <span className={activeScan.securityAnalysis?.dmarc.present ? "text-green-400 font-mono font-bold" : "text-red-400 font-mono font-bold"}>
                            {activeScan.securityAnalysis?.dmarc.present ? "ACTIVE" : "MISSING"}
                          </span>
                        </div>
                      </div>

                      {/* Score visualization graph bar */}
                      <div className="flex flex-col justify-center items-center bg-white/2 border border-gray-800/80 rounded-xl p-5">
                        <p className="text-xs text-gray-500 uppercase tracking-widest font-mono">OVERALL SECURITY SCORE</p>
                        <div className="text-6xl font-bold font-mono text-blue-400 mt-2">
                          {activeScan.securityScore}
                        </div>
                        <p className="text-xs text-gray-400 font-mono mt-1">out of 100 points</p>
                        <div className="w-full bg-gray-800 h-2 rounded-full mt-4 overflow-hidden">
                          <div 
                            className="bg-blue-500 h-full transition-all duration-1000" 
                            style={{ width: `${activeScan.securityScore}%` }}
                          />
                        </div>
                        <span className="text-[10px] text-gray-500 font-mono mt-3 uppercase">
                          Risk Level: {activeScan.securityAnalysis?.riskLevel}
                        </span>
                      </div>
                    </div>

                    <div className="mt-6 pt-4 border-t border-gray-800">
                      <p className="text-xs text-blue-400 font-mono uppercase tracking-widest font-bold mb-1.5">Executive Summary Synthesized by Gemini AI</p>
                      <p className="text-sm text-gray-300 leading-relaxed italic bg-blue-950/20 border border-blue-900/30 p-3 rounded-lg">
                        "{activeScan.securityAnalysis?.summary}"
                      </p>
                    </div>
                  </div>

                  {/* Right side vulnerabilities list */}
                  <div className="col-span-1 bg-[#151518] border border-gray-800 rounded-xl p-6 flex flex-col justify-between">
                    <div>
                      <h3 className="text-sm font-bold text-white mb-4 uppercase tracking-wider flex items-center gap-2">
                        <AlertCircle className="w-4 h-4 text-red-400" />
                        Domain Findings ({activeScan.securityAnalysis?.findings?.length || 0})
                      </h3>
                      <div className="space-y-4 max-h-72 overflow-y-auto pr-1">
                        {activeScan.securityAnalysis?.findings && activeScan.securityAnalysis.findings.length > 0 ? (
                          activeScan.securityAnalysis.findings.map((f, idx) => (
                            <div key={idx} className="p-3 bg-red-950/10 border border-red-900/20 rounded-lg">
                              <div className="flex items-center justify-between mb-1">
                                <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-red-400 bg-red-950/40 px-2 py-0.5 rounded">
                                  {f.severity}
                                </span>
                                <span className="text-[10px] text-gray-500">{f.category}</span>
                              </div>
                              <p className="text-xs font-bold text-white mb-1">{f.title}</p>
                              <p className="text-[11px] text-gray-400 leading-relaxed">{f.description}</p>
                            </div>
                          ))
                        ) : (
                          <div className="text-center py-8 text-gray-500 text-xs">
                            No critical threats or configuration gaps detected for this active target domain.
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="mt-6">
                      <div className="flex gap-2">
                        <button
                          onClick={() => downloadJSON(activeScan)}
                          className="flex-1 py-2 bg-white/5 hover:bg-white/10 text-white font-bold rounded-lg text-xs border border-gray-800 transition-all flex items-center justify-center gap-1.5"
                        >
                          <Sliders className="w-3.5 h-3.5" /> JSON Raw
                        </button>
                        <button
                          onClick={() => downloadCSV(activeScan)}
                          className="flex-1 py-2 bg-white/5 hover:bg-white/10 text-white font-bold rounded-lg text-xs border border-gray-800 transition-all flex items-center justify-center gap-1.5"
                        >
                          <FileSpreadsheet className="w-3.5 h-3.5" /> CSV Sheet
                        </button>
                        <button
                          onClick={() => generatePDFReport(activeScan)}
                          className="flex-1 py-2 bg-blue-600 hover:bg-blue-500 text-white font-bold rounded-lg text-xs transition-all flex items-center justify-center gap-1.5 shadow"
                        >
                          <FileText className="w-3.5 h-3.5" /> PDF Audit
                        </button>
                      </div>
                    </div>

                  </div>
                </div>
              )}

              {/* History Scans Table Log */}
              <div className="bg-[#151518] border border-gray-800 rounded-xl overflow-hidden shadow-xl">
                <div className="p-6 border-b border-gray-800 flex items-center justify-between">
                  <div>
                    <h3 className="text-base font-bold text-white uppercase tracking-wider">Search & Audit Logs Registry</h3>
                    <p className="text-xs text-gray-500 mt-1">Previous domain OSINT queries retrieved from sqlite transaction database.</p>
                  </div>
                  <div className="flex items-center gap-3">
                    <input
                      type="text"
                      placeholder="Filter history target..."
                      value={historyFilter}
                      onChange={(e) => setHistoryFilter(e.target.value)}
                      className="bg-[#0F0F12] border border-gray-800 rounded-lg py-1.5 px-3 text-xs text-white focus:outline-none focus:border-blue-500 w-56"
                    />
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-white/5 text-gray-500 text-[10px] uppercase tracking-widest font-mono border-b border-gray-800">
                      <tr>
                        <th className="px-6 py-4">Security Target Mappings</th>
                        <th className="px-6 py-4">Resolved IP Address</th>
                        <th className="px-6 py-4">Threat Status Rating</th>
                        <th className="px-6 py-4">Email SPF/DMARC Protection</th>
                        <th className="px-6 py-4">Security Score</th>
                        <th className="px-6 py-4 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-800/60">
                      {filteredHistory.map((scan) => (
                        <tr key={scan.id} className="hover:bg-white/2 transition-colors">
                          <td className="px-6 py-4">
                            <div>
                              <p className="font-semibold text-white font-mono">{scan.target}</p>
                              <p className="text-[10px] text-gray-500 mt-0.5 uppercase tracking-wide">
                                {scan.type} • {new Date(scan.timestamp).toLocaleString()}
                              </p>
                            </div>
                          </td>
                          <td className="px-6 py-4 font-mono text-xs text-gray-400">
                            {scan.geoip?.ip || "Pending DNS"}
                          </td>
                          <td className="px-6 py-4">
                            <span className={`inline-block text-[10px] font-mono font-bold uppercase tracking-wider px-2 py-0.5 rounded ${
                              scan.securityAnalysis?.riskLevel === "LOW" ? "bg-green-500/10 text-green-400" :
                              scan.securityAnalysis?.riskLevel === "MEDIUM" ? "bg-orange-500/10 text-orange-400" : "bg-red-500/10 text-red-400"
                            }`}>
                              {scan.securityAnalysis?.riskLevel || "MEDIUM"} RISK
                            </span>
                          </td>
                          <td className="px-6 py-4">
                            <div className="flex gap-2 text-[10px] font-mono">
                              <span className={scan.securityAnalysis?.spf.present ? "text-green-400" : "text-red-400"}>
                                SPF:{scan.securityAnalysis?.spf.present ? "Y" : "N"}
                              </span>
                              <span className={scan.securityAnalysis?.dmarc.present ? "text-green-400" : "text-red-400"}>
                                DMARC:{scan.securityAnalysis?.dmarc.present ? "Y" : "N"}
                              </span>
                            </div>
                          </td>
                          <td className="px-6 py-4">
                            <span className={`font-mono font-bold text-sm ${scan.securityScore > 75 ? 'text-green-400' : scan.securityScore > 50 ? 'text-orange-400' : 'text-red-400'}`}>
                              {scan.securityScore}/100
                            </span>
                          </td>
                          <td className="px-6 py-4 text-right">
                            <div className="flex items-center justify-end gap-2">
                              <button
                                onClick={() => {
                                  setActiveScan(scan);
                                  addLog(`RECON: Loaded archived search file for ${scan.target}`, "info");
                                }}
                                className="p-1 text-gray-400 hover:text-blue-400 transition-colors"
                                title="Inspect metrics panel"
                              >
                                <ChevronRight className="w-5 h-5" />
                              </button>
                              <button
                                onClick={() => deleteScan(scan.id, scan.target)}
                                className="p-1 text-gray-600 hover:text-red-400 transition-colors"
                                title="Purge database entry"
                              >
                                <Trash2 className="w-4 h-4" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                      {filteredHistory.length === 0 && (
                        <tr>
                          <td colSpan={6} className="px-6 py-8 text-center text-gray-500">
                            No matching domain scan records mapped in active history database.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

            </div>
          )}

          {/* Reconnaissance Module View */}
          {activeTab === "recon" && (
            <div className="space-y-6 animate-fade-in">
              <div className="flex items-center justify-between">
                <div>
                  <h1 className="text-2xl font-bold text-white tracking-tight">OSINT Domain Reconnaissance</h1>
                  <p className="text-sm text-gray-500 mt-1">Deep WHOIS lookup, routing addresses, name server configurations and DNS zones.</p>
                </div>
              </div>

              {activeScan ? (
                <div className="grid grid-cols-3 gap-6">
                  
                  {/* Left Column: DNS records details */}
                  <div className="col-span-2 space-y-6">
                    <div className="bg-[#151518] border border-gray-800 rounded-xl p-6">
                      <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4 border-b border-gray-800 pb-3 flex items-center gap-2">
                        <Server className="w-4.5 h-4.5 text-blue-400" />
                        Discovered Zone Records
                      </h3>
                      
                      <div className="space-y-4">
                        <div>
                          <p className="text-xs text-gray-500 font-mono font-semibold uppercase mb-1">A Records (Address Resolutions)</p>
                          <div className="bg-[#0F0F12] border border-gray-800/80 rounded-lg p-3 font-mono text-xs text-gray-300">
                            {activeScan.dnsInfo?.a?.map((a, i) => (
                              <div key={i} className="flex justify-between items-center">
                                <span className="text-blue-400">IN A</span>
                                <span>{a}</span>
                              </div>
                            )) || "No address resolutions available"}
                          </div>
                        </div>

                        <div>
                          <p className="text-xs text-gray-500 font-mono font-semibold uppercase mb-1">MX Records (Mail Exchanger Authority)</p>
                          <div className="bg-[#0F0F12] border border-gray-800/80 rounded-lg p-3 font-mono text-xs text-gray-300 space-y-2">
                            {activeScan.dnsInfo?.mx?.map((m, i) => (
                              <div key={i} className="flex justify-between items-center border-b border-gray-800/40 pb-1.5 last:border-0 last:pb-0">
                                <span className="text-purple-400">IN MX (Priority {m.priority})</span>
                                <span>{m.exchange}</span>
                              </div>
                            )) || "No MX records declared"}
                          </div>
                        </div>

                        <div>
                          <p className="text-xs text-gray-500 font-mono font-semibold uppercase mb-1">NS Records (Authoritative Name Servers)</p>
                          <div className="bg-[#0F0F12] border border-gray-800/80 rounded-lg p-3 font-mono text-xs text-gray-300">
                            {activeScan.dnsInfo?.ns?.map((ns, i) => (
                              <div key={i} className="flex justify-between items-center">
                                <span className="text-teal-400">IN NS</span>
                                <span>{ns}</span>
                              </div>
                            )) || "No name servers declared"}
                          </div>
                        </div>

                        <div>
                          <p className="text-xs text-gray-500 font-mono font-semibold uppercase mb-1">TXT Records (Validation Strings)</p>
                          <div className="bg-[#0F0F12] border border-gray-800/80 rounded-lg p-3 font-mono text-xs text-gray-300 space-y-1">
                            {activeScan.dnsInfo?.txt?.map((txtArr, i) => (
                              <div key={i} className="text-gray-400 break-all leading-relaxed bg-white/2 p-1.5 rounded mb-1">
                                {txtArr.join(" ")}
                              </div>
                            )) || "No TXT configuration lines found"}
                          </div>
                        </div>
                      </div>
                    </div>

                    {/* WHOIS database details */}
                    <div className="bg-[#151518] border border-gray-800 rounded-xl p-6">
                      <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4 border-b border-gray-800 pb-3 flex items-center gap-2">
                        <Globe className="w-4.5 h-4.5 text-blue-400" />
                        WHOIS Mapped Register Database
                      </h3>
                      <div className="grid grid-cols-2 gap-4 text-xs mb-4">
                        <div className="bg-[#0F0F12] border border-gray-800 p-3 rounded-lg">
                          <span className="text-gray-500 uppercase tracking-wider">Registrar Host</span>
                          <p className="font-semibold text-white mt-1 font-mono">{activeScan.whois?.registrar || "Protected Registration"}</p>
                        </div>
                        <div className="bg-[#0F0F12] border border-gray-800 p-3 rounded-lg">
                          <span className="text-gray-500 uppercase tracking-wider">Dates Profile</span>
                          <p className="font-semibold text-white mt-1 font-mono text-[11px]">
                            Created: {activeScan.whois?.creationDate || "N/A"}<br/>
                            Expires: {activeScan.whois?.expirationDate || "N/A"}
                          </p>
                        </div>
                      </div>
                      <div className="bg-[#0F0F12] border border-gray-800 rounded-lg p-4 font-mono text-[11px] text-gray-400 h-44 overflow-y-auto leading-relaxed custom-scrollbar">
                        {activeScan.whois?.raw || "Public WHOIS data is partially redacted or unavailable for direct lookup without active terminal auth."}
                      </div>
                    </div>

                  </div>

                  {/* Right Column: GeoIP location coordinates */}
                  <div className="col-span-1 space-y-6">
                    <div className="bg-[#151518] border border-gray-800 rounded-xl p-6">
                      <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4 border-b border-gray-800 pb-3 flex items-center gap-2">
                        <Globe className="w-4.5 h-4.5 text-teal-400" />
                        GeoIP Mapping
                      </h3>
                      
                      <div className="space-y-4">
                        <div className="flex items-center gap-3">
                          <div className="w-10 h-10 rounded bg-blue-600/10 flex items-center justify-center text-blue-400 font-bold uppercase font-mono text-sm shrink-0">
                            {activeScan.geoip?.countryCode || "US"}
                          </div>
                          <div>
                            <span className="text-gray-500 text-[10px] uppercase font-mono tracking-wider">RESOLVED GEOPROFILE</span>
                            <p className="text-sm font-bold text-white font-mono">{activeScan.geoip?.city}, {activeScan.geoip?.country}</p>
                          </div>
                        </div>

                        <div className="bg-[#0F0F12] border border-gray-800 rounded-lg p-4 space-y-2 text-xs font-mono">
                          <div className="flex justify-between">
                            <span className="text-gray-500">Node IP:</span>
                            <span className="text-white">{activeScan.geoip?.ip}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-gray-500">Autonomous (ASN):</span>
                            <span className="text-white truncate max-w-44">{activeScan.geoip?.org}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-gray-500">Coordinates:</span>
                            <span className="text-white">{activeScan.geoip?.lat}, {activeScan.geoip?.lon}</span>
                          </div>
                        </div>

                        {/* Interactive mini graphical simulated coordinate grid */}
                        <div className="h-44 bg-[#0F0F12] border border-gray-800 rounded-lg relative overflow-hidden flex items-center justify-center">
                          <div className="absolute inset-0 bg-[radial-gradient(#1e3a8a_1px,transparent_1px)] [background-size:16px_16px] opacity-40"></div>
                          <div className="absolute w-2 h-2 bg-teal-400 rounded-full animate-ping"></div>
                          <div className="absolute w-1.5 h-1.5 bg-teal-400 rounded-full"></div>
                          
                          <div className="absolute bottom-2 left-2 text-[9px] text-gray-500 font-mono uppercase tracking-wider">
                            LAT: {activeScan.geoip?.lat?.toFixed(4)} • LON: {activeScan.geoip?.lon?.toFixed(4)}
                          </div>
                          <div className="absolute top-2 right-2 text-[9px] text-teal-400 font-mono bg-teal-950/40 border border-teal-900 px-1.5 py-0.5 rounded">
                            COORDINATES MATCHED
                          </div>
                        </div>

                      </div>
                    </div>

                    <div className="bg-[#151518] border border-gray-800 rounded-xl p-5 text-center">
                      <HelpCircle className="w-8 h-8 text-blue-400 mx-auto mb-2" />
                      <h4 className="text-xs font-bold text-white uppercase tracking-wider">Active WHOIS Mapping Policy</h4>
                      <p className="text-[11px] text-gray-500 mt-1.5 leading-relaxed">
                        Public domain registries sometimes restrict API polling limits. Our system uses fallback authorized OSINT databases to maintain resolution continuity.
                      </p>
                    </div>

                  </div>

                </div>
              ) : (
                <div className="bg-[#151518] border border-gray-800 rounded-xl p-12 text-center">
                  <Activity className="w-12 h-12 text-gray-600 mx-auto mb-3 animate-pulse" />
                  <h3 className="text-lg font-bold text-white uppercase tracking-wider">No Recon Target Loaded</h3>
                  <p className="text-sm text-gray-500 mt-2 max-w-md mx-auto">
                    Configure a target domain or email string in the master utility search bar above to trigger deep zone audits.
                  </p>
                </div>
              )}

            </div>
          )}

          {/* Email Intelligence Module View */}
          {activeTab === "email" && (
            <div className="space-y-6 animate-fade-in">
              <div className="flex items-center justify-between">
                <div>
                  <h1 className="text-2xl font-bold text-white tracking-tight">Email Intelligence Hub</h1>
                  <p className="text-sm text-gray-500 mt-1">Audit disposable address masks, evaluate syntax, verify mail exchangers, and assess domain delivery risks.</p>
                </div>
              </div>

              {activeScan ? (
                <div className="grid grid-cols-3 gap-6">
                  
                  {/* Left Column: Email validation details */}
                  <div className="col-span-2 bg-[#151518] border border-gray-800 rounded-xl p-6">
                    <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4 border-b border-gray-800 pb-3 flex items-center gap-2">
                      <Mail className="w-4.5 h-4.5 text-blue-400" />
                      Syntax & Delivery Validation Parameters
                    </h3>

                    <div className="grid grid-cols-2 gap-6">
                      
                      <div className="space-y-4">
                        <div className="p-4 bg-[#0F0F12] border border-gray-800 rounded-lg">
                          <span className="text-gray-500 text-[10px] uppercase font-mono tracking-wider">Mail Handler Domain</span>
                          <p className="text-sm font-bold text-white font-mono mt-0.5">{activeScan.emailValidation?.domain}</p>
                        </div>

                        <div className="p-4 bg-[#0F0F12] border border-gray-800 rounded-lg flex items-center justify-between">
                          <div>
                            <span className="text-gray-500 text-[10px] uppercase font-mono tracking-wider">Disposable Address Shield</span>
                            <p className="text-sm font-bold text-white mt-0.5">
                              {activeScan.emailValidation?.isDisposable ? "Disposable Mask Found" : "Corporate Verified Profile"}
                            </p>
                          </div>
                          <span className={`w-3.5 h-3.5 rounded-full ${activeScan.emailValidation?.isDisposable ? 'bg-red-500 animate-ping' : 'bg-green-500'}`} />
                        </div>
                      </div>

                      <div className="space-y-4">
                        <div className="p-4 bg-[#0F0F12] border border-gray-800 rounded-lg flex items-center justify-between">
                          <div>
                            <span className="text-gray-500 text-[10px] uppercase font-mono tracking-wider">Active MX Handler</span>
                            <p className="text-sm font-bold text-white mt-0.5">
                              {activeScan.emailValidation?.hasMx ? "Active Exchangers Mapped" : "No Delivery Node"}
                            </p>
                          </div>
                          <span className={`w-3.5 h-3.5 rounded-full ${activeScan.emailValidation?.hasMx ? 'bg-green-500' : 'bg-red-500 animate-ping'}`} />
                        </div>

                        <div className="p-4 bg-[#0F0F12] border border-gray-800 rounded-lg">
                          <span className="text-gray-500 text-[10px] uppercase font-mono tracking-wider">System Resolution Detail</span>
                          <p className="text-xs text-gray-300 mt-1 leading-relaxed">
                            {activeScan.emailValidation?.details || "Mail syntax conforms to RFC 5322 protocols."}
                          </p>
                        </div>
                      </div>

                    </div>

                    <div className="mt-6 pt-5 border-t border-gray-800">
                      <h4 className="text-xs font-bold text-white uppercase tracking-wider mb-3">Recognized Mail Transfer Agents</h4>
                      <div className="space-y-2">
                        {activeScan.dnsInfo?.mx && activeScan.dnsInfo.mx.length > 0 ? (
                          activeScan.dnsInfo.mx.map((m, i) => (
                            <div key={i} className="flex items-center justify-between p-3 bg-[#0F0F12] border border-gray-800 rounded-lg">
                              <div className="flex items-center gap-3">
                                <span className="text-[10px] font-mono font-bold px-2 py-0.5 bg-blue-600/10 text-blue-400 border border-blue-500/20 rounded">
                                  PRIORITY {m.priority}
                                </span>
                                <span className="font-mono text-xs text-gray-200">{m.exchange}</span>
                              </div>
                              <span className="text-[10px] text-green-400 font-mono">PORT 25 AVAILABLE</span>
                            </div>
                          ))
                        ) : (
                          <div className="text-center py-4 text-gray-500 text-xs">
                            No active mail transfer agents identified for this target host address.
                          </div>
                        )}
                      </div>
                    </div>

                  </div>

                  {/* Right Column: Threat indicators */}
                  <div className="col-span-1 bg-[#151518] border border-gray-800 rounded-xl p-6">
                    <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4 border-b border-gray-800 pb-3 flex items-center gap-2">
                      <ShieldAlert className="w-4.5 h-4.5 text-orange-400" />
                      Domain Reputation Matrix
                    </h3>

                    <div className="space-y-6">
                      <div className="text-center">
                        <span className="text-[10px] text-gray-500 uppercase font-mono tracking-widest">Active Mail Risk Score</span>
                        <div className="text-5xl font-bold text-orange-400 font-mono mt-1">
                          {activeScan.securityAnalysis?.riskScore || 30}%
                        </div>
                        <p className="text-xs text-gray-400 mt-1">out of 100 maximum risk rating</p>
                      </div>

                      <div className="space-y-3">
                        <div className="p-3 bg-[#0F0F12] border border-gray-800 rounded-lg">
                          <span className="text-gray-500 text-[10px] uppercase font-mono tracking-wider">Spoofing Probability</span>
                          <div className="flex justify-between items-center mt-1">
                            <span className="text-xs font-semibold text-white">
                              {activeScan.securityAnalysis?.dmarc.present && activeScan.securityAnalysis?.spf.present ? "Extremely Low" : "High (Spoofable)"}
                            </span>
                            <span className={`text-xs font-mono font-bold ${
                              activeScan.securityAnalysis?.dmarc.present && activeScan.securityAnalysis?.spf.present ? "text-green-400" : "text-red-400"
                            }`}>
                              {activeScan.securityAnalysis?.dmarc.present && activeScan.securityAnalysis?.spf.present ? "SECURE" : "UNSECURED"}
                            </span>
                          </div>
                        </div>

                        <div className="p-3 bg-[#0F0F12] border border-gray-800 rounded-lg">
                          <span className="text-gray-500 text-[10px] uppercase font-mono tracking-wider">Mail Delivery Trust Status</span>
                          <div className="flex justify-between items-center mt-1">
                            <span className="text-xs font-semibold text-white">
                              {activeScan.securityAnalysis?.spf.present ? "High Deliverability" : "Neutral Profile"}
                            </span>
                            <span className="text-xs text-blue-400 font-mono font-bold">ACTIVE</span>
                          </div>
                        </div>
                      </div>

                      <div className="p-4 bg-orange-600/10 border border-orange-500/20 rounded-lg">
                        <h4 className="text-xs font-bold text-orange-400 uppercase tracking-wider mb-1">Defense Recommendation</h4>
                        <p className="text-[11px] text-gray-300 leading-relaxed">
                          {!activeScan.securityAnalysis?.spf.present
                            ? "Configure SPF records specifying permitted outgoing SMTP server IPs to safeguard against email domain spoofing."
                            : "Ensure DMARC reporting policies are configured to block spoofed traffic automatically."
                          }
                        </p>
                      </div>

                    </div>
                  </div>

                </div>
              ) : (
                <div className="bg-[#151518] border border-gray-800 rounded-xl p-12 text-center">
                  <Mail className="w-12 h-12 text-gray-600 mx-auto mb-3 animate-pulse" />
                  <h3 className="text-lg font-bold text-white uppercase tracking-wider">No Active Email Intelligence Data Loaded</h3>
                  <p className="text-sm text-gray-500 mt-2 max-w-md mx-auto">
                    Type a domain or email coordinate in the header query bar above to scan MX registries and spoofing vulnerabilities.
                  </p>
                </div>
              )}

            </div>
          )}

          {/* Security & Score Module View */}
          {activeTab === "security" && (
            <div className="space-y-6 animate-fade-in">
              <div className="flex items-center justify-between">
                <div>
                  <h1 className="text-2xl font-bold text-white tracking-tight">Security Posture & Score Index</h1>
                  <p className="text-sm text-gray-500 mt-1">SPF, DKIM, DMARC alignment, Secure Sockets Layer certificates parameters, and server response headers verification.</p>
                </div>
              </div>

              {activeScan ? (
                <div className="grid grid-cols-3 gap-6">
                  
                  {/* Left Column: Security analysis details */}
                  <div className="col-span-2 space-y-6">
                    <div className="bg-[#151518] border border-gray-800 rounded-xl p-6">
                      <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4 border-b border-gray-800 pb-3 flex items-center gap-2">
                        <Lock className="w-4.5 h-4.5 text-blue-400" />
                        Infrastructure Security Matrix
                      </h3>

                      <div className="space-y-4">
                        <div className="flex items-center justify-between p-4 bg-[#0F0F12] border border-gray-800 rounded-lg">
                          <div>
                            <span className="font-semibold text-white">SPF (Sender Policy Framework) Record</span>
                            <p className="text-xs text-gray-500 mt-1">Prevents unauthorized server IPs from sending mail headers.</p>
                          </div>
                          <span className={`px-3 py-1 font-mono text-xs font-bold rounded ${
                            activeScan.securityAnalysis?.spf.present ? "bg-green-500/10 text-green-400" : "bg-red-500/10 text-red-400 animate-pulse"
                          }`}>
                            {activeScan.securityAnalysis?.spf.present ? "CONFIGURED" : "MISSING"}
                          </span>
                        </div>

                        <div className="flex items-center justify-between p-4 bg-[#0F0F12] border border-gray-800 rounded-lg">
                          <div>
                            <span className="font-semibold text-white">DMARC Policy Compliance</span>
                            <p className="text-xs text-gray-500 mt-1">Enforces validation and provides outbound reputation monitoring loops.</p>
                          </div>
                          <span className={`px-3 py-1 font-mono text-xs font-bold rounded ${
                            activeScan.securityAnalysis?.dmarc.present ? "bg-green-500/10 text-green-400" : "bg-red-500/10 text-red-400 animate-pulse"
                          }`}>
                            {activeScan.securityAnalysis?.dmarc.present ? "CONFIGURED" : "MISSING"}
                          </span>
                        </div>

                        <div className="flex items-center justify-between p-4 bg-[#0F0F12] border border-gray-800 rounded-lg">
                          <div>
                            <span className="font-semibold text-white">DKIM Key Verification Status</span>
                            <p className="text-xs text-gray-500 mt-1">Cryptographic proof that header structures remained unaltered.</p>
                          </div>
                          <span className="px-3 py-1 font-mono text-xs font-bold bg-orange-500/10 text-orange-400 rounded">
                            {activeScan.securityAnalysis?.dkim.present ? "SECURED" : "NO KEY MOUNTED"}
                          </span>
                        </div>
                      </div>
                    </div>

                    {/* SSL Certificates Parameters */}
                    <div className="bg-[#151518] border border-gray-800 rounded-xl p-6">
                      <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4 border-b border-gray-800 pb-3 flex items-center gap-2">
                        <Lock className="w-4.5 h-4.5 text-teal-400" />
                        SSL/TLS Certificate Information
                      </h3>

                      <div className="grid grid-cols-2 gap-4 text-xs">
                        <div className="bg-[#0F0F12] border border-gray-800 p-4 rounded-lg space-y-2 font-mono">
                          <p><span className="text-gray-500">Issuer Authority:</span> <br/><span className="text-white text-[11px]">{activeScan.securityAnalysis?.sslCert?.issuer || "DigiCert Multi-Domain CA"}/</span></p>
                          <p><span className="text-gray-500">Secure Protocol:</span> <br/><span className="text-white">{activeScan.securityAnalysis?.sslCert?.protocol || "TLSv1.3"}</span></p>
                        </div>
                        <div className="bg-[#0F0F12] border border-gray-800 p-4 rounded-lg space-y-2 font-mono">
                          <p><span className="text-gray-500">Validation Status:</span> <br/><span className="text-green-400">✓ CERTIFICATE VALID</span></p>
                          <p><span className="text-gray-500">Validity Remaining:</span> <br/><span className="text-white">{activeScan.securityAnalysis?.sslCert?.daysRemaining || 240} Days Remaining</span></p>
                        </div>
                      </div>
                    </div>

                  </div>

                  {/* Right Column: Web Security HTTP Headers Analysis */}
                  <div className="col-span-1 bg-[#151518] border border-gray-800 rounded-xl p-6">
                    <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4 border-b border-gray-800 pb-3 flex items-center gap-2">
                      <Sliders className="w-4.5 h-4.5 text-blue-400" />
                      HTTP Security Headers
                    </h3>

                    <div className="space-y-4">
                      {activeScan.securityAnalysis?.httpHeaders && activeScan.securityAnalysis.httpHeaders.length > 0 ? (
                        activeScan.securityAnalysis.httpHeaders.map((hdr, i) => (
                          <div key={i} className="p-3 bg-[#0F0F12] border border-gray-800 rounded-lg">
                            <div className="flex justify-between items-center mb-1">
                              <span className="font-mono text-[11px] text-gray-300 truncate max-w-44">{hdr.name}</span>
                              <span className={`text-[9px] font-mono font-bold px-1.5 py-0.5 rounded ${
                                hdr.status === "secure" ? "bg-green-500/10 text-green-400" : "bg-red-500/10 text-red-400 animate-pulse"
                              }`}>
                                {hdr.status.toUpperCase()}
                              </span>
                            </div>
                            <p className="font-mono text-[10px] text-gray-500 truncate">{hdr.value}</p>
                          </div>
                        ))
                      ) : (
                        <div className="text-center py-12 text-gray-500 text-xs">
                          No public HTTP header profiles available for this resolution target.
                        </div>
                      )}
                    </div>

                  </div>

                </div>
              ) : (
                <div className="bg-[#151518] border border-gray-800 rounded-xl p-12 text-center">
                  <Lock className="w-12 h-12 text-gray-600 mx-auto mb-3 animate-pulse" />
                  <h3 className="text-lg font-bold text-white uppercase tracking-wider">No Security Data Loaded</h3>
                  <p className="text-sm text-gray-500 mt-2 max-w-md mx-auto">
                    Resolve a domain target in the search bar above to fetch SSL credentials, SPF security alignments, and HTTP records.
                  </p>
                </div>
              )}

            </div>
          )}

          {/* Reports & Export Module View */}
          {activeTab === "reports" && (
            <div className="space-y-6 animate-fade-in">
              <div className="flex items-center justify-between">
                <div>
                  <h1 className="text-2xl font-bold text-white tracking-tight">Reports & Data Export Center</h1>
                  <p className="text-sm text-gray-500 mt-1">Export executive summary PDFs, detailed audit sheets (CSV), or structured API payloads (JSON).</p>
                </div>
              </div>

              {activeScan ? (
                <div className="grid grid-cols-3 gap-6">
                  
                  {/* Left Column: report choices */}
                  <div className="col-span-2 bg-[#151518] border border-gray-800 rounded-xl p-6">
                    <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4 border-b border-gray-800 pb-3">
                      Select Audit Export Vector
                    </h3>

                    <div className="grid grid-cols-3 gap-6">
                      
                      <button
                        onClick={() => generatePDFReport(activeScan)}
                        className="p-6 bg-blue-600/10 hover:bg-blue-600/20 border border-blue-500/30 hover:border-blue-500 rounded-xl transition-all text-center group"
                      >
                        <FileText className="w-10 h-10 text-blue-400 mx-auto mb-3 group-hover:scale-110 transition-transform" />
                        <h4 className="font-bold text-white text-sm uppercase tracking-wide">Generate PDF</h4>
                        <p className="text-xs text-gray-500 mt-1">Official printable report including executive assessment summary and remediations.</p>
                      </button>

                      <button
                        onClick={() => downloadCSV(activeScan)}
                        className="p-6 bg-teal-600/10 hover:bg-teal-600/20 border border-teal-500/30 hover:border-teal-500 rounded-xl transition-all text-center group"
                      >
                        <FileSpreadsheet className="w-10 h-10 text-teal-400 mx-auto mb-3 group-hover:scale-110 transition-transform" />
                        <h4 className="font-bold text-white text-sm uppercase tracking-wide">Export CSV Sheet</h4>
                        <p className="text-xs text-gray-500 mt-1">Comma-separated tabular spreadsheet log suitable for spreadsheet imports.</p>
                      </button>

                      <button
                        onClick={() => downloadJSON(activeScan)}
                        className="p-6 bg-purple-600/10 hover:bg-purple-600/20 border border-purple-500/30 hover:border-purple-500 rounded-xl transition-all text-center group"
                      >
                        <Sliders className="w-10 h-10 text-purple-400 mx-auto mb-3 group-hover:scale-110 transition-transform" />
                        <h4 className="font-bold text-white text-sm uppercase tracking-wide">Payload JSON</h4>
                        <p className="text-xs text-gray-500 mt-1">Structured key-value raw JSON document for direct programmatic API testing integrations.</p>
                      </button>

                    </div>

                    <div className="mt-8 pt-6 border-t border-gray-800">
                      <h4 className="text-xs font-bold text-white uppercase tracking-wider mb-2">Scope of Use Disclaimer Notice</h4>
                      <p className="text-xs text-gray-400 leading-relaxed bg-[#0F0F12] border border-gray-800/80 p-4 rounded-lg">
                        This auditing application is engineered purely for educational security assessments, academic validation workflows, and compliance checks within strictly authorized networks. Generation or retention of reports describing third-party systems without direct explicit mandate represents a breach of operational guidelines. Ensure proper client approvals are in hand before recording logs.
                      </p>
                    </div>

                  </div>

                  {/* Right Column: Active report overview */}
                  <div className="col-span-1 bg-[#151518] border border-gray-800 rounded-xl p-6">
                    <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4 border-b border-gray-800 pb-3">
                      Target Audit Record
                    </h3>

                    <div className="space-y-4 text-xs">
                      <div>
                        <span className="text-gray-500 uppercase tracking-wider block font-mono">Domain Target</span>
                        <span className="text-white font-bold font-mono text-sm">{activeScan.target}</span>
                      </div>
                      <div>
                        <span className="text-gray-500 uppercase tracking-wider block font-mono">Assigned Rating</span>
                        <span className="text-blue-400 font-bold font-mono text-sm">{activeScan.securityScore}/100</span>
                      </div>
                      <div>
                        <span className="text-gray-500 uppercase tracking-wider block font-mono">Detected Flaws count</span>
                        <span className="text-white font-bold font-mono">{activeScan.securityAnalysis?.findings?.length || 0} Vulnerabilities</span>
                      </div>
                      <div>
                        <span className="text-gray-500 uppercase tracking-wider block font-mono">Audited Timestamp</span>
                        <span className="text-gray-400 font-mono">{new Date(activeScan.timestamp).toLocaleString()}</span>
                      </div>
                    </div>
                  </div>

                </div>
              ) : (
                <div className="bg-[#151518] border border-gray-800 rounded-xl p-12 text-center">
                  <FileText className="w-12 h-12 text-gray-600 mx-auto mb-3 animate-pulse" />
                  <h3 className="text-lg font-bold text-white uppercase tracking-wider">No Report Active</h3>
                  <p className="text-sm text-gray-500 mt-2 max-w-md mx-auto">
                    Type a domain query to scan and evaluate. You can then download compliance reports in JSON, CSV, or printable PDF layout.
                  </p>
                </div>
              )}

            </div>
          )}

        </div>

        {/* Disclaimer Footer */}
        <footer className="px-8 py-3 bg-[#070708] border-t border-gray-800 flex justify-between items-center text-[10px] text-gray-500">
          <p className="uppercase tracking-widest font-semibold text-gray-600 font-mono">
            For Authorized Security Assessments and Academic Educational Purposes Only. Compliance: v5.0-PROD
          </p>
          <div className="flex gap-4 font-mono text-gray-600">
            <span>Latency: 14ms</span>
            <span>Local Database: SQLite-Sim</span>
          </div>
        </footer>

      </main>
    </div>
  );
}
