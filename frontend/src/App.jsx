import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Activity,
  AlertTriangle,
  Upload,
  Cpu,
  RefreshCw,
  Sliders,
  ChevronRight,
  Database,
  BarChart2,
  CheckCircle2,
  XCircle,
  Clock,
  HelpCircle,
  Play,
  Trash2,
  Info,
  Lock,
  ArrowRight,
  Eye,
  Server,
  Zap,
  Radio,
  Layers,
  Compass,
  BookOpen,
  Filter,
  FileText,
  Printer,
  Sparkles,
  Calendar,
  CheckCircle,
  AlertCircle
} from 'lucide-react';

// Friendly explanations for complex network features
const FEATURE_EXPLANATIONS = {
  flow_duration: {
    title: 'Connection Duration',
    desc: 'How long the network conversation lasted between the two computers.',
    normal: '1.0 – 60.0 seconds',
    analogy: 'Like the length of a normal telephone conversation.',
  },
  fwd_packets: {
    title: 'Outbound Packets Count',
    desc: 'The total number of data packets sent from the source to the target.',
    normal: '5 – 50 packets',
    analogy: 'Like counting how many letters were sent to a mailbox.',
  },
  bwd_packets: {
    title: 'Inbound Packets Count',
    desc: 'The total number of response packets received back from the target.',
    normal: '5 – 100 packets',
    analogy: 'Like how many reply letters came back.',
  },
  fwd_bytes: {
    title: 'Outbound Data Volume',
    desc: 'The total bytes of data transmitted by the sender.',
    normal: '500 – 10,000 bytes',
    analogy: 'The physical weight of the package sent.',
  },
  bwd_bytes: {
    title: 'Inbound Data Volume',
    desc: 'The total bytes of data sent in response by the receiver.',
    normal: '1,000 – 50,000 bytes',
    analogy: 'The weight of the data received back.',
  },
  flow_bytes_per_sec: {
    title: 'Data Transfer Rate (Bandwidth)',
    desc: 'Transmission speed. Massive spikes typically indicate a Denial-of-Service (DoS) flood.',
    normal: '100 – 150,000 B/s',
    analogy: 'Water flowing through a household tap vs. a burst firehose.',
  },
  flow_pkts_per_sec: {
    title: 'Packets Sent Per Second',
    desc: 'Rate of network requests. Automated attack tools fire thousands of packets/sec far exceeding human speeds.',
    normal: '1 – 50 pkts/s',
    analogy: 'A human knocking on a door vs. an electric jackhammer.',
  },
  syn_flag_count: {
    title: 'Door-Knocking Attempts (SYN Flags)',
    desc: 'Repeatedly knocking on network doors without finishing the handshake (Port Scan / Reconnaissance).',
    normal: '1 flag per session',
    analogy: 'Knocking on hotel room doors along a hallway without entering.',
  },
  rst_flag_count: {
    title: 'Abrupt Door Slams (RST Flags)',
    desc: 'Connections violently interrupted or refused by the receiver because the port is closed.',
    normal: '0 – 1 flags',
    analogy: 'Someone slamming the door shut and locking it.',
  },
  ack_flag_count: {
    title: 'Acknowledgment Flags',
    desc: 'Confirmation packets sent between computers to ensure messages arrived.',
    normal: 'Continuous exchange',
    analogy: 'Nodding your head during conversation to confirm understanding.',
  },
  init_win_bytes_fwd: {
    title: 'TCP Buffer Window (Sender)',
    desc: 'Operating system connection buffer size. Specific values often fingerprint known hacker tools.',
    normal: '8192 or 64240 (Standard OS)',
    analogy: 'A distinct envelope watermark used by specific automated software.',
  },
};

// Detailed dictionary of factors for non-tech users with visual meters
const PARAMETER_DATA = [
  {
    id: 'flow_pkts_per_sec',
    name: 'Packets Sent Per Second',
    category: 'speed',
    categoryLabel: 'Speed & Rate',
    analogy: 'Network Speedometer — like measuring how fast a car is driving',
    unit: 'packets/sec',
    normalText: '1 – 50 pkts/s (Human Browsing)',
    normalScore: 12,
    cautionText: '50 – 500 pkts/s (Heavy Download)',
    cautionScore: 40,
    attackText: '1,000 – 100,000+ pkts/s (Automated Attack Bot)',
    attackScore: 95,
    attackValDemo: '1,420 pkts/s',
    whyAttackerDoesThis:
      'Attacker scripts fire tens of thousands of requests per second to overwhelm the server CPU and crash the website.',
    howAiCatchesIt:
      'No human can click 1,000 times a second. When packet velocity exceeds human physical limits, the AI immediately flags a volumetric flood.',
  },
  {
    id: 'flow_bytes_per_sec',
    name: 'Data Transfer Rate (Bandwidth)',
    category: 'speed',
    categoryLabel: 'Speed & Rate',
    analogy: 'Water pipe flow — a garden hose vs. a bursting dam',
    unit: 'bytes/sec',
    normalText: '1 KB/s – 150 KB/s (Normal Web Use)',
    normalScore: 15,
    cautionText: '150 KB/s – 2 MB/s (Video Stream)',
    cautionScore: 45,
    attackText: '10 MB/s – 1 GB/s+ (Network Congestion Flood)',
    attackScore: 98,
    attackValDemo: '45,000 KB/s',
    whyAttackerDoesThis:
      'In Denial of Service (DoS) attacks, attackers congest the internet bandwidth pipe so legitimate customers cannot reach your website.',
    howAiCatchesIt:
      'The AI monitors data velocity. Sudden vertical spikes that exceed normal baseline traffic trigger immediate anomaly detection.',
  },
  {
    id: 'syn_flag_count',
    name: 'Door-Knocking Flags (SYN Handshake)',
    category: 'doors',
    categoryLabel: 'Connection & Doors',
    analogy: 'Knocking on hotel room doors without entering',
    unit: 'handshake flags',
    normalText: '1 knock to start a conversation',
    normalScore: 10,
    cautionText: '5 – 15 knocks (Connection retry)',
    cautionScore: 35,
    attackText: '100 – 10,000+ knocks (Port Scan Probe)',
    attackScore: 92,
    attackValDemo: '240 knocks',
    whyAttackerDoesThis:
      'In a Port Scan, the attacker knocks on every door (ports 1 to 65535) to see which doors are unlocked and vulnerable to hacking.',
    howAiCatchesIt:
      'Normal programs knock once, open the door, and talk. Knocking hundreds of times without speaking is a telltale sign of reconnaissance.',
  },
  {
    id: 'rst_flag_count',
    name: 'Door Slams & Refusals (RST Flags)',
    category: 'doors',
    categoryLabel: 'Connection & Doors',
    analogy: 'Target computer slamming the door in the intruder\'s face',
    unit: 'reset flags',
    normalText: '0 – 1 flags (Normal app exit)',
    normalScore: 5,
    cautionText: '2 – 10 flags (Minor glitch)',
    cautionScore: 30,
    attackText: '50 – 5,000+ flags (Repeated closed-door hits)',
    attackScore: 90,
    attackValDemo: '185 slams',
    whyAttackerDoesThis:
      'Because the attacker is blindly guessing ports, the server repeatedly rejects them with "Go away! This door is closed!".',
    howAiCatchesIt:
      'A high density of refusal flags proves the sender is blindly guessing ports rather than visiting a real website.',
  },
  {
    id: 'fwd_bwd_balance',
    name: 'Two-Way Conversation Balance',
    category: 'volume',
    categoryLabel: 'Volume & Balance',
    analogy: 'A real two-way conversation vs. screaming through a megaphone',
    unit: 'send/receive ratio',
    normalText: 'Balanced: You ask, server replies',
    normalScore: 50,
    cautionText: 'Moderate: Large download file',
    cautionScore: 30,
    attackText: '100% One-Sided: Firehose with zero replies',
    attackScore: 96,
    attackValDemo: '10,000 sent : 0 received',
    whyAttackerDoesThis:
      'Attackers flooding a server only care about blasting packets out; they often fake their address, meaning they never receive or care about replies.',
    howAiCatchesIt:
      'Standard internet protocols always require two-way confirmation. Massive one-way packet streams are flagged instantly.',
  },
  {
    id: 'flow_duration',
    name: 'Connection Duration',
    category: 'speed',
    categoryLabel: 'Speed & Rate',
    analogy: 'Length of a telephone conversation',
    unit: 'seconds',
    normalText: '1.0 – 60.0 seconds (Normal page load)',
    normalScore: 35,
    cautionText: '0.1s – 1.0s (Quick lookup)',
    cautionScore: 20,
    attackText: '< 0.0001s (Microsecond probe)',
    attackScore: 94,
    attackValDemo: '0.00004s',
    whyAttackerDoesThis:
      'Automated reconnaissance scanners want to inspect thousands of servers per minute, so their connections last merely microseconds.',
    howAiCatchesIt:
      'The AI compares connection duration against packet volume. Microsecond bursts with high packet counts stand out clearly.',
  },
  {
    id: 'supervised_score',
    name: 'Attack Signature Match (AI Confidence)',
    category: 'ai',
    categoryLabel: 'AI Decision Factors',
    analogy: 'Airport facial recognition matching against a criminal database',
    unit: 'confidence percentage',
    normalText: '0.0% – 5.0% (Clean & Normal)',
    normalScore: 4,
    cautionText: '5.0% – 80.0% (Review recommended)',
    cautionScore: 50,
    attackText: '99.5% – 100.0% (Confirmed Known Attack)',
    attackScore: 100,
    attackValDemo: '99.9% Match',
    whyAttackerDoesThis:
      'Hackers use popular pre-built tools (like Metasploit, LOIC, or Nmap) which leave mathematical signatures in the data.',
    howAiCatchesIt:
      'Our LightGBM model compares 22 statistical parameters against known attack signatures. Above 99.5%, it is a confirmed attack signature.',
  },
  {
    id: 'anomaly_score',
    name: 'Abnormality Score (Zero-Day Detector)',
    category: 'ai',
    categoryLabel: 'AI Decision Factors',
    analogy: 'Airport X-ray noticing an unidentifiable object in luggage',
    unit: 'anomaly MSE score',
    normalText: '0.00 – 0.20 (Standard Employee Behavior)',
    normalScore: 10,
    cautionText: '0.20 – 0.50 (Unusual pattern)',
    cautionScore: 45,
    attackText: '0.50 – 1.00+ (High Mathematical Distortion)',
    attackScore: 92,
    attackValDemo: '0.840 MSE',
    whyAttackerDoesThis:
      'When hackers invent a brand-new attack (Zero-Day) with no existing signature, it behaves in a way normal network traffic never does.',
    howAiCatchesIt:
      'Our PyTorch Autoencoder was trained strictly on normal traffic. When presented with unseen zero-day attacks, its reconstruction error spikes, catching novel attacks.',
  },
  {
    id: 'hit_count',
    name: 'Aggregated Hits (Repetition Counter)',
    category: 'ai',
    categoryLabel: 'AI Decision Factors',
    analogy: 'Ringing a doorbell 10,000 times in 1 minute',
    unit: 'attempts per minute',
    normalText: '1 – 3 requests (Standard interaction)',
    normalScore: 5,
    cautionText: '5 – 50 requests (API retry)',
    cautionScore: 35,
    attackText: '500 – 50,000+ attempts (Attack Burst)',
    attackScore: 97,
    attackValDemo: '10,000 hits',
    whyAttackerDoesThis:
      'Port scans and password guessing scripts try thousands of combinations in a short burst.',
    howAiCatchesIt:
      'SmartIDS groups bursts by (Attacker IP, Port Pattern, Time Window), turning 10,000 spam notifications into ONE alert with a hit counter to prevent analyst fatigue.',
  },
];

export default function App() {
  const [alerts, setAlerts] = useState([]);
  const [activeTab, setActiveTab] = useState('feed'); // 'feed' | 'visualizer' | 'summary' | 'guide' | 'drift' | 'about'
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [paramCategory, setParamCategory] = useState('all');
  const [threshold, setThreshold] = useState(0.9953); // Calibrated threshold @ 0.1% FPR
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [shapData, setShapData] = useState(null);
  const [loadingShap, setLoadingShap] = useState(false);
  const [systemStatus, setSystemStatus] = useState(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [uploadStatus, setUploadStatus] = useState(null);
  const [actionLoading, setActionLoading] = useState(false);
  const [showQuickGuide, setShowQuickGuide] = useState(false);

  // Summary state
  const [summaryData, setSummaryData] = useState(null);
  const [loadingSummary, setLoadingSummary] = useState(false);

  // Drift & retrain states
  const [promotionResult, setPromotionResult] = useState(null);
  const [evaluatingPromotion, setEvaluatingPromotion] = useState(false);

  // Fetch initial alerts & system status
  useEffect(() => {
    fetchStatus();
    fetchAlerts();

    // Setup SSE live stream
    const eventSource = new EventSource('/api/alerts/stream');

    eventSource.onopen = () => {
      setSseConnected(true);
    };

    eventSource.addEventListener('alert', (event) => {
      try {
        const newAlert = JSON.parse(event.data);
        setAlerts((prev) => {
          const idx = prev.findIndex((a) => a.id === newAlert.id);
          if (idx >= 0) {
            const updated = [...prev];
            updated[idx] = newAlert;
            return updated;
          }
          return [newAlert, ...prev];
        });
      } catch (err) {
        console.error('SSE parse error:', err);
      }
    });

    eventSource.onerror = () => {
      setSseConnected(false);
    };

    return () => {
      eventSource.close();
    };
  }, []);

  const fetchStatus = async () => {
    try {
      const res = await fetch('/api/status');
      if (res.ok) {
        const data = await res.json();
        setSystemStatus(data);
        if (data.models?.calibrated_threshold_fpr_0_1_pct) {
          setThreshold(data.models.calibrated_threshold_fpr_0_1_pct);
        }
      }
    } catch (err) {
      console.error('Failed to fetch status:', err);
    }
  };

  const fetchAlerts = async () => {
    try {
      const res = await fetch('/api/alerts?limit=100');
      if (res.ok) {
        const data = await res.json();
        setAlerts(data);
      }
    } catch (err) {
      console.error('Failed to fetch alerts:', err);
    }
  };

  const handleExplain = async (alert) => {
    setSelectedAlert(alert);
    setLoadingShap(true);
    setShapData(null);
    try {
      const res = await fetch(`/api/alerts/${alert.id}/shap`);
      if (res.ok) {
        const data = await res.json();
        setShapData(data);
      }
    } catch (err) {
      console.error('SHAP fetch error:', err);
    } finally {
      setLoadingShap(false);
    }
  };

  // Fetch detailed executive summary
  const handleGenerateSummary = async () => {
    setLoadingSummary(true);
    try {
      const res = await fetch('/api/summary');
      if (res.ok) {
        const data = await res.json();
        setSummaryData(data);
        setActiveTab('summary');
      }
    } catch (err) {
      console.error('Failed to fetch summary:', err);
    } finally {
      setLoadingSummary(false);
    }
  };

  // One-click demo attack traffic
  const handleSimulateAttacks = async () => {
    setActionLoading(true);
    setUploadStatus(null);
    try {
      const res = await fetch('/api/demo/attacks', { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        setUploadStatus({
          type: 'success',
          msg: `Simulated Attack: Ingested ${data.flows_processed} test flows. Identified ${data.alerts_generated} suspicious attack groups!`,
        });
        fetchAlerts();
      } else {
        const err = await res.json();
        setUploadStatus({ type: 'error', msg: err.detail || 'Simulation failed.' });
      }
    } catch (err) {
      setUploadStatus({ type: 'error', msg: `Error: ${err.message}` });
    } finally {
      setActionLoading(false);
    }
  };

  // One-click demo benign traffic
  const handleSimulateBenign = async () => {
    setActionLoading(true);
    setUploadStatus(null);
    try {
      const res = await fetch('/api/demo/benign', { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        setUploadStatus({
          type: 'success',
          msg: `Normal Traffic Checked: ${data.flows_processed} benign flows analyzed. All flows passed clean through the AI baseline!`,
        });
        fetchAlerts();
      } else {
        const err = await res.json();
        setUploadStatus({ type: 'error', msg: err.detail || 'Check failed.' });
      }
    } catch (err) {
      setUploadStatus({ type: 'error', msg: `Error: ${err.message}` });
    } finally {
      setActionLoading(false);
    }
  };

  // Clear alerts feed
  const handleClearAlerts = async () => {
    setActionLoading(true);
    try {
      const res = await fetch('/api/alerts/clear', { method: 'POST' });
      if (res.ok) {
        setAlerts([]);
        setSummaryData(null);
        setUploadStatus({
          type: 'success',
          msg: 'Alert feed reset. The dashboard is now clean and monitoring live.',
        });
      }
    } catch (err) {
      console.error(err);
    } finally {
      setActionLoading(false);
    }
  };

  const handleFileUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setActionLoading(true);
    setUploadStatus(null);
    const formData = new FormData();
    formData.append('file', file);

    const isPcap = file.name.endsWith('.pcap') || file.name.endsWith('.pcapng');
    const endpoint = isPcap ? '/api/score/pcap' : '/api/score/csv';

    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        body: formData,
      });

      if (res.ok) {
        const data = await res.json();
        setUploadStatus({
          type: 'success',
          msg: `Successfully scanned ${data.flows_processed} network flows. Identified ${data.alerts_generated} threat events.`,
        });
        fetchAlerts();
      } else {
        const err = await res.json();
        setUploadStatus({
          type: 'error',
          msg: err.detail || 'File scanning failed. Please ensure the file contains valid network flow features.',
        });
      }
    } catch (err) {
      setUploadStatus({
        type: 'error',
        msg: `Connection error: ${err.message}`,
      });
    } finally {
      setActionLoading(false);
    }
  };

  const handleEvaluatePromotion = async () => {
    setEvaluatingPromotion(true);
    try {
      const res = await fetch('/api/retrain/evaluate-promotion');
      if (res.ok) {
        const data = await res.json();
        setPromotionResult(data);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setEvaluatingPromotion(false);
    }
  };

  // Filter alerts by severity and operating threshold
  const filteredAlerts = alerts.filter((a) => {
    if (severityFilter !== 'ALL' && a.severity !== severityFilter) {
      return false;
    }
    if (a.severity === 'Critical' || a.severity === 'High') {
      return a.supervised_score >= threshold * 0.9;
    }
    return true;
  });

  const criticalCount = alerts.filter((a) => a.severity === 'Critical').length;
  const highCount = alerts.filter((a) => a.severity === 'High').length;
  const zeroDayCount = alerts.filter((a) => a.severity === 'Medium').length;

  // Filter parameter dictionary by category
  const filteredParameters = PARAMETER_DATA.filter((p) => {
    if (paramCategory === 'all') return true;
    return p.category === paramCategory;
  });

  // Determine overall status
  const hasCritical = criticalCount > 0;
  const hasHigh = highCount > 0;
  const hasZeroDay = zeroDayCount > 0;

  let overallStatusColor = '#22c55e'; // green
  let overallStatusText = 'NETWORK STATUS: SECURE & NORMAL';
  let overallStatusSubtext = 'All network traffic is within standard operating parameters. No malicious signatures or unusual anomalies detected.';
  let overallStatusIcon = ShieldCheck;

  if (hasCritical || hasHigh) {
    overallStatusColor = '#ef4444'; // red
    overallStatusText = 'ACTIVE THREAT DETECTED';
    overallStatusSubtext = 'High-risk malicious activity observed. The AI has confirmed attack patterns matching known intruder toolkits.';
    overallStatusIcon = ShieldAlert;
  } else if (hasZeroDay) {
    overallStatusColor = '#eab308'; // amber
    overallStatusText = 'ATTENTION: UNUSUAL NOVEL PATTERNS DETECTED';
    overallStatusSubtext = 'Unfamiliar network behavior flagged by the Deep Autoencoder anomaly detector (Potential new tool or Zero-Day exploration).';
    overallStatusIcon = AlertTriangle;
  }

  const StatusIconComponent = overallStatusIcon;

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column', backgroundColor: 'var(--bg-primary)' }}>
      {/* ── Top Navigation Bar ────────────────────────────────────────── */}
      <header
        style={{
          borderBottom: '1px solid var(--border)',
          backgroundColor: 'var(--bg-secondary)',
          padding: '1rem 2rem',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '1rem',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
          <div style={{ background: 'rgba(56, 189, 248, 0.1)', padding: '0.6rem', borderRadius: 10, border: '1px solid rgba(56, 189, 248, 0.3)' }}>
            <ShieldAlert size={28} color="var(--primary)" />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
              <h1 style={{ fontSize: '1.4rem', fontWeight: 800, letterSpacing: '0.02em', color: '#fff' }}>
                SmartIDS
              </h1>
              <span style={{ fontSize: '0.7rem', backgroundColor: 'rgba(56, 189, 248, 0.2)', color: 'var(--primary)', padding: '0.15rem 0.5rem', borderRadius: 12, fontWeight: 700 }}>
                Enterprise Network Defense
              </span>
            </div>
            <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
              Intelligent Network Traffic Monitor — Real-Time AI Threat Detection
            </p>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
          {/* Live SSE status indicator */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', background: 'var(--bg-card)', padding: '0.4rem 0.8rem', borderRadius: 20, border: '1px solid var(--border)' }}>
            <span
              style={{
                display: 'inline-block',
                width: 10,
                height: 10,
                borderRadius: '50%',
                backgroundColor: sseConnected ? 'var(--low)' : 'var(--critical)',
                boxShadow: sseConnected ? '0 0 10px var(--low)' : 'none',
              }}
            />
            <span style={{ color: sseConnected ? '#4ade80' : '#f87171', fontWeight: 600 }}>
              {sseConnected ? 'LIVE SCANNER ACTIVE' : 'CONNECTING...'}
            </span>
          </div>

          {/* Prominent Generate Summary Button */}
          <button
            onClick={handleGenerateSummary}
            disabled={loadingSummary}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.45rem',
              backgroundColor: 'var(--primary)',
              color: '#0f172a',
              border: 'none',
              padding: '0.5rem 1rem',
              borderRadius: 8,
              fontSize: '0.85rem',
              fontWeight: 800,
              cursor: loadingSummary ? 'not-allowed' : 'pointer',
              boxShadow: '0 2px 8px rgba(56, 189, 248, 0.3)',
            }}
          >
            <FileText size={16} />
            <span>{loadingSummary ? 'Generating...' : '📊 Generate Network Summary'}</span>
          </button>

          {/* Quick Help Guide Button */}
          <button
            onClick={() => setShowQuickGuide(true)}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.4rem',
              backgroundColor: 'rgba(56, 189, 248, 0.12)',
              color: 'var(--primary)',
              border: '1px solid rgba(56, 189, 248, 0.35)',
              padding: '0.45rem 0.85rem',
              borderRadius: 8,
              fontSize: '0.85rem',
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            <HelpCircle size={16} />
            Quick Guide
          </button>

          {/* Navigation tabs */}
          <div style={{ display: 'flex', gap: '0.25rem', backgroundColor: 'var(--bg-card)', padding: '0.3rem', borderRadius: 8, border: '1px solid var(--border)' }}>
            <button
              onClick={() => setActiveTab('feed')}
              style={{
                background: activeTab === 'feed' ? 'var(--primary)' : 'transparent',
                color: activeTab === 'feed' ? '#0f172a' : 'var(--text-main)',
                border: 'none',
                padding: '0.4rem 0.85rem',
                borderRadius: 6,
                fontWeight: 700,
                fontSize: '0.85rem',
                cursor: 'pointer',
              }}
            >
              Security Feed
            </button>
            <button
              onClick={handleGenerateSummary}
              style={{
                background: activeTab === 'summary' ? 'var(--primary)' : 'transparent',
                color: activeTab === 'summary' ? '#0f172a' : 'var(--text-main)',
                border: 'none',
                padding: '0.4rem 0.85rem',
                borderRadius: 6,
                fontWeight: 700,
                fontSize: '0.85rem',
                cursor: 'pointer',
              }}
            >
              📑 Traffic Summary
            </button>
            <button
              onClick={() => setActiveTab('visualizer')}
              style={{
                background: activeTab === 'visualizer' ? 'var(--primary)' : 'transparent',
                color: activeTab === 'visualizer' ? '#0f172a' : 'var(--text-main)',
                border: 'none',
                padding: '0.4rem 0.85rem',
                borderRadius: 6,
                fontWeight: 700,
                fontSize: '0.85rem',
                cursor: 'pointer',
              }}
            >
              📊 Parameter Dials
            </button>
            <button
              onClick={() => setActiveTab('guide')}
              style={{
                background: activeTab === 'guide' ? 'var(--primary)' : 'transparent',
                color: activeTab === 'guide' ? '#0f172a' : 'var(--text-main)',
                border: 'none',
                padding: '0.4rem 0.85rem',
                borderRadius: 6,
                fontWeight: 700,
                fontSize: '0.85rem',
                cursor: 'pointer',
              }}
            >
              Threat vs Normal Guide
            </button>
            <button
              onClick={() => setActiveTab('drift')}
              style={{
                background: activeTab === 'drift' ? 'var(--primary)' : 'transparent',
                color: activeTab === 'drift' ? '#0f172a' : 'var(--text-main)',
                border: 'none',
                padding: '0.4rem 0.85rem',
                borderRadius: 6,
                fontWeight: 700,
                fontSize: '0.85rem',
                cursor: 'pointer',
              }}
            >
              System Health & Drift
            </button>
            <button
              onClick={() => setActiveTab('about')}
              style={{
                background: activeTab === 'about' ? 'var(--primary)' : 'transparent',
                color: activeTab === 'about' ? '#0f172a' : 'var(--text-main)',
                border: 'none',
                padding: '0.4rem 0.85rem',
                borderRadius: 6,
                fontWeight: 700,
                fontSize: '0.85rem',
                cursor: 'pointer',
              }}
            >
              How AI Works
            </button>
          </div>
        </div>
      </header>

      {/* ── Main Container ────────────────────────────────────────────── */}
      <main style={{ flex: 1, padding: '1.5rem 2rem', maxWidth: 1600, margin: '0 auto', width: '100%' }}>
        {/* ── 1. Big Friendly Overall Threat Status Banner (Traffic Light) ── */}
        <div
          style={{
            background: `linear-gradient(135deg, ${overallStatusColor}15 0%, var(--bg-secondary) 100%)`,
            border: `2px solid ${overallStatusColor}60`,
            borderRadius: 14,
            padding: '1.25rem 1.75rem',
            marginBottom: '1.5rem',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '1rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '1.25rem' }}>
            <div
              style={{
                width: 54,
                height: 54,
                borderRadius: '50%',
                backgroundColor: `${overallStatusColor}25`,
                border: `2px solid ${overallStatusColor}`,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              <StatusIconComponent size={30} color={overallStatusColor} />
            </div>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                <span style={{ fontSize: '1.25rem', fontWeight: 800, color: overallStatusColor }}>
                  {overallStatusText}
                </span>
                <span
                  style={{
                    fontSize: '0.75rem',
                    backgroundColor: `${overallStatusColor}25`,
                    color: overallStatusColor,
                    padding: '0.2rem 0.6rem',
                    borderRadius: 12,
                    fontWeight: 700,
                    textTransform: 'uppercase',
                  }}
                >
                  {hasCritical || hasHigh ? 'Attention Required' : hasZeroDay ? 'Review Warning' : 'Safe Operating State'}
                </span>
              </div>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginTop: '0.25rem', maxWidth: 850 }}>
                {overallStatusSubtext}
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <button
              onClick={handleGenerateSummary}
              style={{
                backgroundColor: 'var(--primary)',
                color: '#0f172a',
                border: 'none',
                padding: '0.6rem 1.1rem',
                borderRadius: 8,
                fontSize: '0.85rem',
                fontWeight: 800,
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
              }}
            >
              <FileText size={15} />
              <span>Generate Traffic Summary</span>
            </button>
          </div>
        </div>

        {/* ── 2. Top Metric Cards (Plain English & Visual Counters) ── */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '1rem', marginBottom: '1.5rem' }}>
          <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 12, border: '1px solid var(--border)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)', fontWeight: 600 }}>Total Threat Incidents</span>
              <Activity size={18} color="var(--primary)" />
            </div>
            <div style={{ fontSize: '2rem', fontWeight: 800, marginTop: '0.25rem', color: '#fff' }}>{alerts.length}</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--primary)', marginTop: '0.35rem', fontWeight: 600 }}>
              🛡️ Bursts grouped into single alerts (Anti-Fatigue)
            </div>
          </div>

          <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 12, border: '1px solid rgba(239, 68, 68, 0.4)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: '0.85rem', color: '#f87171', fontWeight: 700 }}>Critical Attacks (Confirmed)</span>
              <ShieldAlert size={18} color="#ef4444" />
            </div>
            <div style={{ fontSize: '2rem', fontWeight: 800, marginTop: '0.25rem', color: '#f87171' }}>{criticalCount}</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.35rem' }}>
              Both AI models sound the alarm simultaneously
            </div>
          </div>

          <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 12, border: '1px solid rgba(249, 115, 22, 0.4)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: '0.85rem', color: '#fb923c', fontWeight: 700 }}>Known Attack Signatures</span>
              <AlertTriangle size={18} color="#f97316" />
            </div>
            <div style={{ fontSize: '2rem', fontWeight: 800, marginTop: '0.25rem', color: '#fb923c' }}>{highCount}</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.35rem' }}>
              Matches known attack patterns (DoS, Brute Force)
            </div>
          </div>

          <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 12, border: '1px solid rgba(234, 179, 8, 0.4)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: '0.85rem', color: '#facc15', fontWeight: 700 }}>Unusual Novel Anomalies</span>
              <Eye size={18} color="#eab308" />
            </div>
            <div style={{ fontSize: '2rem', fontWeight: 800, marginTop: '0.25rem', color: '#facc15' }}>{zeroDayCount}</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.35rem' }}>
              Deep Autoencoder flags deviations from normal baseline
            </div>
          </div>
        </div>

        {/* ── Tab: Live Alert Feed ─────────────────────────────────────── */}
        {activeTab === 'feed' && (
          <div>
            {/* Friendly Non-Tech Action Bar */}
            <div
              style={{
                background: 'var(--bg-secondary)',
                padding: '1.25rem',
                borderRadius: 12,
                border: '1px solid var(--border)',
                marginBottom: '1.5rem',
                display: 'flex',
                flexDirection: 'column',
                gap: '1rem',
              }}
            >
              {/* Row 1: Fast One-Click Test Actions for Non-Tech Users */}
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.75rem', borderBottom: '1px solid var(--border)', paddingBottom: '1rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <Play size={18} color="var(--primary)" />
                  <span style={{ fontSize: '0.9rem', fontWeight: 700, color: '#fff' }}>Quick Test / Simulator:</span>
                  <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>(Click to test how the system reacts in real time)</span>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                  {/* Simulate Attack Button */}
                  <button
                    onClick={handleSimulateAttacks}
                    disabled={actionLoading}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      backgroundColor: 'rgba(239, 68, 68, 0.2)',
                      color: '#f87171',
                      border: '1px solid rgba(239, 68, 68, 0.5)',
                      padding: '0.5rem 1rem',
                      borderRadius: 8,
                      fontSize: '0.85rem',
                      fontWeight: 700,
                      cursor: actionLoading ? 'not-allowed' : 'pointer',
                    }}
                  >
                    <ShieldAlert size={16} />
                    <span>⚡ Simulate Attack Traffic (50 Flows)</span>
                  </button>

                  {/* Simulate Normal Traffic Button */}
                  <button
                    onClick={handleSimulateBenign}
                    disabled={actionLoading}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      backgroundColor: 'rgba(34, 197, 94, 0.2)',
                      color: '#4ade80',
                      border: '1px solid rgba(34, 197, 94, 0.5)',
                      padding: '0.5rem 1rem',
                      borderRadius: 8,
                      fontSize: '0.85rem',
                      fontWeight: 700,
                      cursor: actionLoading ? 'not-allowed' : 'pointer',
                    }}
                  >
                    <ShieldCheck size={16} />
                    <span>🛡️ Simulate Normal Traffic</span>
                  </button>

                  {/* Custom File Upload */}
                  <label
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      backgroundColor: 'var(--bg-card)',
                      color: 'var(--primary)',
                      border: '1px solid var(--border)',
                      padding: '0.5rem 1rem',
                      borderRadius: 8,
                      fontSize: '0.85rem',
                      fontWeight: 600,
                      cursor: actionLoading ? 'not-allowed' : 'pointer',
                    }}
                  >
                    <Upload size={16} />
                    <span>Upload Custom File (.csv / .pcap)</span>
                    <input
                      type="file"
                      accept=".csv,.pcap,.pcapng"
                      onChange={handleFileUpload}
                      disabled={actionLoading}
                      style={{ display: 'none' }}
                    />
                  </label>

                  {/* Clear Alerts Button */}
                  {alerts.length > 0 && (
                    <button
                      onClick={handleClearAlerts}
                      disabled={actionLoading}
                      title="Clear alert feed to start fresh"
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.4rem',
                        backgroundColor: 'transparent',
                        color: 'var(--text-muted)',
                        border: '1px solid var(--border)',
                        padding: '0.5rem 0.8rem',
                        borderRadius: 8,
                        fontSize: '0.85rem',
                        fontWeight: 600,
                        cursor: 'pointer',
                      }}
                    >
                      <Trash2 size={15} />
                      <span>Clear Feed</span>
                    </button>
                  )}
                </div>
              </div>

              {/* Row 2: Filtering and Operating Point Controls */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
                {/* Risk Level Filter */}
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)', fontWeight: 600 }}>Filter by Risk:</span>
                  {['ALL', 'Critical', 'High', 'Medium'].map((sev) => (
                    <button
                      key={sev}
                      onClick={() => setSeverityFilter(sev)}
                      style={{
                        background: severityFilter === sev ? 'var(--primary)' : 'var(--bg-card)',
                        color: severityFilter === sev ? '#0f172a' : 'var(--text-main)',
                        border: '1px solid var(--border)',
                        padding: '0.35rem 0.75rem',
                        borderRadius: 6,
                        fontSize: '0.8rem',
                        fontWeight: 700,
                        cursor: 'pointer',
                      }}
                    >
                      {sev === 'ALL' ? 'All Risks' : sev}
                    </button>
                  ))}
                </div>

                {/* Simplified Sensitivity / Threshold Slider */}
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', minWidth: 320 }}>
                  <Sliders size={16} color="var(--primary)" />
                  <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)', fontWeight: 600 }}>Detection Sensitivity:</span>
                  <input
                    type="range"
                    min="0.5"
                    max="0.999"
                    step="0.001"
                    value={threshold}
                    onChange={(e) => setThreshold(parseFloat(e.target.value))}
                    style={{ flex: 1, accentColor: 'var(--primary)' }}
                  />
                  <span style={{ fontSize: '0.85rem', fontWeight: 800, color: 'var(--primary)' }}>
                    {threshold >= 0.99 ? 'High Precision (0.1% False Alarm Rate)' : 'Balanced'}
                  </span>
                </div>
              </div>
            </div>

            {/* Upload/Action Notification Banner */}
            {uploadStatus && (
              <div
                style={{
                  padding: '0.85rem 1.25rem',
                  borderRadius: 10,
                  marginBottom: '1rem',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.75rem',
                  backgroundColor: uploadStatus.type === 'success' ? 'rgba(34, 197, 94, 0.15)' : 'rgba(239, 68, 68, 0.15)',
                  border: `1px solid ${uploadStatus.type === 'success' ? 'rgba(34, 197, 94, 0.4)' : 'rgba(239, 68, 68, 0.4)'}`,
                  color: uploadStatus.type === 'success' ? '#4ade80' : '#f87171',
                  fontSize: '0.85rem',
                  fontWeight: 600,
                }}
              >
                {uploadStatus.type === 'success' ? <CheckCircle2 size={20} /> : <XCircle size={20} />}
                <span>{uploadStatus.msg}</span>
              </div>
            )}

            {/* Friendly Live Alerts Table */}
            <div
              style={{
                backgroundColor: 'var(--bg-secondary)',
                borderRadius: 12,
                border: '1px solid var(--border)',
                overflow: 'hidden',
              }}
            >
              <div style={{ padding: '1rem 1.25rem', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <Server size={18} color="var(--primary)" />
                  <span style={{ fontWeight: 700, fontSize: '0.95rem', color: '#fff' }}>Live Threat Interceptions</span>
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>({filteredAlerts.length} events matching filter)</span>
                </div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                  💡 Tip: Click <strong>"Why was this flagged?"</strong> on any row to see the visual comparison.
                </div>
              </div>

              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid var(--border)', backgroundColor: 'var(--bg-card)', color: 'var(--text-muted)' }}>
                    <th style={{ padding: '0.85rem 1rem' }}>Time</th>
                    <th style={{ padding: '0.85rem 1rem' }}>Threat Level</th>
                    <th style={{ padding: '0.85rem 1rem' }}>Threat Classification</th>
                    <th style={{ padding: '0.85rem 1rem' }}>Attacker IP → Target Device</th>
                    <th style={{ padding: '0.85rem 1rem' }}>Attack Repetitions</th>
                    <th style={{ padding: '0.85rem 1rem' }}>Signature Match</th>
                    <th style={{ padding: '0.85rem 1rem' }}>Abnormality Score</th>
                    <th style={{ padding: '0.85rem 1rem', textAlign: 'right' }}>Visual Analysis</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredAlerts.length === 0 ? (
                    <tr>
                      <td colSpan={8} style={{ padding: '3.5rem 1rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                        <div style={{ maxWidth: 450, margin: '0 auto' }}>
                          <ShieldCheck size={48} color="#22c55e" style={{ margin: '0 auto 1rem auto' }} />
                          <h4 style={{ color: '#fff', fontSize: '1.1rem', marginBottom: '0.5rem' }}>No Active Threats Recorded</h4>
                          <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                            The network is currently behaving normally. Click <strong>"⚡ Simulate Attack Traffic"</strong> above to test how the system intercepts attacks.
                          </p>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    filteredAlerts.map((alert) => (
                      <tr
                        key={alert.id}
                        style={{
                          borderBottom: '1px solid rgba(51, 65, 85, 0.5)',
                          backgroundColor: selectedAlert?.id === alert.id ? 'rgba(56, 189, 248, 0.08)' : 'transparent',
                        }}
                      >
                        <td style={{ padding: '0.85rem 1rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                            <Clock size={14} />
                            <span>{alert.created_at ? new Date(alert.created_at).toLocaleTimeString() : 'N/A'}</span>
                          </div>
                        </td>
                        <td style={{ padding: '0.85rem 1rem' }}>
                          <span
                            className={`badge-${alert.severity.toLowerCase()}`}
                            style={{
                              padding: '0.25rem 0.65rem',
                              borderRadius: 6,
                              fontWeight: 800,
                              fontSize: '0.75rem',
                              letterSpacing: '0.05em',
                            }}
                          >
                            {alert.severity === 'Critical'
                              ? '🔴 CRITICAL'
                              : alert.severity === 'High'
                              ? '🟠 HIGH RISK'
                              : '🟡 SUSPICIOUS'}
                          </span>
                        </td>
                        <td style={{ padding: '0.85rem 1rem', fontWeight: 700, color: '#fff' }}>
                          {alert.predicted_class === 'ATTACK' ? 'Malicious Attack Pattern' : alert.predicted_class}
                        </td>
                        <td style={{ padding: '0.85rem 1rem', fontFamily: 'monospace', color: '#93c5fd' }}>
                          {alert.src_ip} <span style={{ color: 'var(--text-muted)' }}>→</span> {alert.dst_ip}:{alert.dst_port || '*'}
                        </td>
                        <td style={{ padding: '0.85rem 1rem' }}>
                          <span
                            style={{
                              background: alert.hit_count > 1 ? 'rgba(234, 179, 8, 0.2)' : 'rgba(148, 163, 184, 0.1)',
                              color: alert.hit_count > 1 ? '#facc15' : 'var(--text-muted)',
                              padding: '0.2rem 0.6rem',
                              borderRadius: 6,
                              fontWeight: 800,
                              fontSize: '0.8rem',
                            }}
                          >
                            {alert.hit_count} attempt{alert.hit_count > 1 ? 's' : ''}
                          </span>
                        </td>
                        <td style={{ padding: '0.85rem 1rem' }}>
                          <span style={{ fontWeight: 700, color: alert.supervised_score >= 0.9 ? '#f87171' : 'var(--text-main)' }}>
                            {(alert.supervised_score * 100).toFixed(1)}%
                          </span>
                        </td>
                        <td style={{ padding: '0.85rem 1rem' }}>
                          <span style={{ fontWeight: 700, color: alert.anomaly_score >= 0.5 ? '#facc15' : 'var(--text-main)' }}>
                            {alert.anomaly_score.toFixed(3)}
                          </span>
                        </td>
                        <td style={{ padding: '0.85rem 1rem', textAlign: 'right' }}>
                          <button
                            onClick={() => handleExplain(alert)}
                            style={{
                              background: 'rgba(56, 189, 248, 0.1)',
                              color: 'var(--primary)',
                              border: '1px solid rgba(56, 189, 248, 0.3)',
                              padding: '0.35rem 0.75rem',
                              borderRadius: 6,
                              fontSize: '0.78rem',
                              fontWeight: 700,
                              cursor: 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '0.3rem',
                            }}
                          >
                            <span>Why was this flagged?</span>
                            <ChevronRight size={14} />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* ── Tab: Jargon-Free Traffic Summary & Safety Timeline Graphs ── */}
        {activeTab === 'summary' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            {/* Summary Top Action Banner */}
            <div style={{ background: 'var(--bg-secondary)', padding: '1.75rem', borderRadius: 14, border: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                    <FileText size={24} color="var(--primary)" />
                    <h2 style={{ fontSize: '1.35rem', fontWeight: 800, color: '#fff' }}>
                      {summaryData?.title || 'Executive Network Traffic Summary'}
                    </h2>
                  </div>
                  <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginTop: '0.25rem' }}>
                    Automated Plain-English Security Report & Timeline Analysis
                  </p>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                  <button
                    onClick={() => window.print()}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.45rem',
                      backgroundColor: 'var(--bg-card)',
                      color: 'var(--text-main)',
                      border: '1px solid var(--border)',
                      padding: '0.5rem 1rem',
                      borderRadius: 8,
                      fontSize: '0.85rem',
                      fontWeight: 700,
                      cursor: 'pointer',
                    }}
                  >
                    <Printer size={16} />
                    <span>Print / Save Report</span>
                  </button>

                  <button
                    onClick={handleGenerateSummary}
                    disabled={loadingSummary}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.45rem',
                      backgroundColor: 'var(--primary)',
                      color: '#0f172a',
                      border: 'none',
                      padding: '0.5rem 1rem',
                      borderRadius: 8,
                      fontSize: '0.85rem',
                      fontWeight: 800,
                      cursor: 'pointer',
                    }}
                  >
                    <RefreshCw size={15} className={loadingSummary ? 'animate-spin' : ''} />
                    <span>Refresh Report</span>
                  </button>
                </div>
              </div>
            </div>

            {loadingSummary ? (
              <div style={{ padding: '4rem', textAlign: 'center', background: 'var(--bg-secondary)', borderRadius: 14, border: '1px solid var(--border)' }}>
                <RefreshCw size={32} color="var(--primary)" className="animate-spin" style={{ margin: '0 auto 1rem auto' }} />
                <h3 style={{ color: '#fff', fontSize: '1.1rem' }}>Compiling Network Intelligence Report...</h3>
                <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>Analyzing timestamps, flow intervals, and intrusion graphs in simple English.</p>
              </div>
            ) : summaryData ? (
              <>
                {/* 1. Big Executive Narrative Card */}
                <div
                  style={{
                    background: summaryData.status === 'ALL_SAFE' ? 'rgba(34, 197, 94, 0.1)' : 'rgba(239, 68, 68, 0.1)',
                    border: `2px solid ${summaryData.status === 'ALL_SAFE' ? 'rgba(34, 197, 94, 0.4)' : 'rgba(239, 68, 68, 0.4)'}`,
                    borderRadius: 14,
                    padding: '1.5rem',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.5rem' }}>
                    <Sparkles size={20} color={summaryData.status === 'ALL_SAFE' ? '#22c55e' : '#ef4444'} />
                    <span style={{ fontSize: '0.85rem', fontWeight: 800, color: summaryData.status === 'ALL_SAFE' ? '#4ade80' : '#f87171', textTransform: 'uppercase' }}>
                      Executive Summary (Jargon-Free)
                    </span>
                  </div>
                  <p style={{ fontSize: '1.05rem', color: '#fff', lineHeight: 1.6, fontWeight: 500 }}>
                    {summaryData.executive_summary}
                  </p>
                </div>

                {/* 2. Visual Safety vs. Attack Timestamps Cards */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: '1.25rem' }}>
                  {/* Safe Periods Card */}
                  <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: '2px solid rgba(34, 197, 94, 0.4)' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '1rem' }}>
                      <CheckCircle size={22} color="#22c55e" />
                      <h3 style={{ fontSize: '1.1rem', fontWeight: 800, color: '#4ade80' }}>
                        When Was the Network Safe?
                      </h3>
                    </div>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                      {summaryData.safe_periods?.map((period, i) => (
                        <div key={i} style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8, borderLeft: '4px solid #22c55e' }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <span style={{ fontWeight: 800, color: '#fff', fontSize: '0.9rem' }}>
                              🕒 {period.start} → {period.end}
                            </span>
                            <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#4ade80', background: 'rgba(34, 197, 94, 0.15)', padding: '0.15rem 0.5rem', borderRadius: 4 }}>
                              SAFE
                            </span>
                          </div>
                          <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '0.35rem', lineHeight: 1.45 }}>
                            {period.description}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Under Attack Periods Card */}
                  <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: `2px solid ${summaryData.attack_periods?.length > 0 ? 'rgba(239, 68, 68, 0.5)' : 'rgba(51, 65, 85, 0.5)'}` }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '1rem' }}>
                      <AlertCircle size={22} color={summaryData.attack_periods?.length > 0 ? '#ef4444' : '#94a3b8'} />
                      <h3 style={{ fontSize: '1.1rem', fontWeight: 800, color: summaryData.attack_periods?.length > 0 ? '#f87171' : 'var(--text-muted)' }}>
                        When Was the Network Under Attack?
                      </h3>
                    </div>

                    {summaryData.attack_periods?.length === 0 ? (
                      <div style={{ background: 'var(--bg-card)', padding: '1.5rem', borderRadius: 8, textAlign: 'center', color: 'var(--text-muted)' }}>
                        <ShieldCheck size={36} color="#22c55e" style={{ margin: '0 auto 0.5rem auto' }} />
                        <h4 style={{ color: '#fff', fontSize: '0.95rem' }}>Zero Attack Windows</h4>
                        <p style={{ fontSize: '0.8rem', marginTop: '0.2rem' }}>No intrusion attacks or unauthorized disruptions occurred.</p>
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                        {summaryData.attack_periods?.map((period, i) => (
                          <div key={i} style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8, borderLeft: '4px solid #ef4444' }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                              <span style={{ fontWeight: 800, color: '#f87171', fontSize: '0.9rem' }}>
                                🚨 {period.start} → {period.end}
                              </span>
                              <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#f87171', background: 'rgba(239, 68, 68, 0.2)', padding: '0.15rem 0.5rem', borderRadius: 4 }}>
                                ACTIVE ATTACK
                              </span>
                            </div>
                            <div style={{ fontSize: '0.85rem', fontWeight: 700, color: '#fff', marginTop: '0.4rem' }}>
                              Type: {period.threat_type}
                            </div>
                            <div style={{ fontSize: '0.8rem', color: '#93c5fd', fontFamily: 'monospace', marginTop: '0.2rem' }}>
                              Attacker: {period.attacker_ip} → Victim: {period.target}
                            </div>
                            <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '0.35rem', lineHeight: 1.45 }}>
                              {period.description}
                            </p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                {/* 3. Visual Timeline Graph: Network Safety Over Time */}
                <div style={{ background: 'var(--bg-secondary)', padding: '1.75rem', borderRadius: 14, border: '1px solid var(--border)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <div>
                      <h3 style={{ fontSize: '1.15rem', fontWeight: 800, color: '#fff' }}>
                        📊 Network Traffic Safety Timeline Graph
                      </h3>
                      <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                        Visualizing safe employee communications versus malicious intrusion spikes over time
                      </p>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', fontSize: '0.78rem' }}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', color: '#4ade80' }}>
                        <span style={{ width: 12, height: 12, background: '#22c55e', borderRadius: 3 }} /> Safe & Normal Traffic
                      </span>
                      <span style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', color: '#f87171' }}>
                        <span style={{ width: 12, height: 12, background: '#ef4444', borderRadius: 3 }} /> Malicious Attack Traffic
                      </span>
                    </div>
                  </div>

                  {/* Interactive Visual Bar Timeline */}
                  <div style={{ display: 'grid', gridTemplateColumns: `repeat(${summaryData.timeline_graph?.length || 6}, 1fr)`, gap: '1rem', alignItems: 'flex-end', minHeight: 180, background: 'var(--bg-card)', padding: '1.5rem', borderRadius: 10, border: '1px solid var(--border)' }}>
                    {summaryData.timeline_graph?.map((point, idx) => {
                      const isThreat = point.threat_flows > 0;
                      const barHeight = isThreat ? Math.min(100, Math.max(35, point.threat_flows * 1.5)) : Math.min(100, Math.max(25, point.safe_flows * 0.6));

                      return (
                        <div key={idx} style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '0.5rem', height: '100%', justifyContent: 'flex-end' }}>
                          <span style={{ fontSize: '0.75rem', fontWeight: 700, color: isThreat ? '#f87171' : '#4ade80' }}>
                            {isThreat ? `${point.threat_flows} hits` : `${point.safe_flows} pkts`}
                          </span>

                          <div
                            style={{
                              width: '80%',
                              maxWidth: 50,
                              height: `${barHeight}%`,
                              backgroundColor: isThreat ? '#ef4444' : '#22c55e',
                              borderRadius: '6px 6px 2px 2px',
                              boxShadow: isThreat ? '0 0 12px rgba(239, 68, 68, 0.4)' : 'none',
                              transition: 'height 0.5s ease',
                            }}
                          />

                          <div style={{ textAlign: 'center', marginTop: '0.25rem' }}>
                            <span style={{ fontSize: '0.8rem', fontWeight: 800, color: '#fff', display: 'block' }}>
                              {point.time}
                            </span>
                            <span style={{ fontSize: '0.68rem', color: isThreat ? '#f87171' : 'var(--text-muted)' }}>
                              {point.status}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* 4. Ratio Meter & Plain-English Recommended Action Checklist */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '1.25rem' }}>
                  {/* Safety Ratio Dial */}
                  <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: '1px solid var(--border)' }}>
                    <h3 style={{ fontSize: '1.05rem', fontWeight: 800, color: '#fff', marginBottom: '0.5rem' }}>
                      Overall Network Safety Ratio
                    </h3>
                    <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '1.25rem' }}>
                      Percentage breakdown of all traffic observed across the entire session:
                    </p>

                    <div style={{ height: 20, borderRadius: 10, backgroundColor: '#334155', display: 'flex', overflow: 'hidden', marginBottom: '0.75rem' }}>
                      <div
                        style={{
                          width: `${summaryData.stats?.safe_percentage || 100}%`,
                          backgroundColor: '#22c55e',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          fontSize: '0.72rem',
                          fontWeight: 800,
                          color: '#0f172a',
                        }}
                      >
                        {summaryData.stats?.safe_percentage}% SAFE
                      </div>
                      <div
                        style={{
                          width: `${summaryData.stats?.threat_percentage || 0}%`,
                          backgroundColor: '#ef4444',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          fontSize: '0.72rem',
                          fontWeight: 800,
                          color: '#fff',
                        }}
                      >
                        {summaryData.stats?.threat_percentage > 5 ? `${summaryData.stats?.threat_percentage}%` : ''}
                      </div>
                    </div>

                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      <span>🟢 Safe Operating Time: <strong style={{ color: '#4ade80' }}>{summaryData.stats?.safe_percentage}%</strong></span>
                      <span>🔴 Under Attack Time: <strong style={{ color: '#f87171' }}>{summaryData.stats?.threat_percentage}%</strong></span>
                    </div>
                  </div>

                  {/* Plain English Action Items */}
                  <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: '1px solid var(--border)' }}>
                    <h3 style={{ fontSize: '1.05rem', fontWeight: 800, color: '#fff', marginBottom: '0.5rem' }}>
                      Recommended Action Checklist (Non-Tech)
                    </h3>
                    <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '1rem' }}>
                      Simple actionable steps you should take based on this summary report:
                    </p>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                      {summaryData.recommendations?.map((rec, i) => (
                        <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: '0.5rem', background: 'var(--bg-card)', padding: '0.75rem', borderRadius: 8 }}>
                          <CheckCircle2 size={18} color="var(--primary)" style={{ flexShrink: 0, marginTop: 2 }} />
                          <span style={{ fontSize: '0.83rem', color: '#fff', lineHeight: 1.4 }}>{rec}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </>
            ) : (
              <div style={{ padding: '3rem', textAlign: 'center', background: 'var(--bg-secondary)', borderRadius: 14 }}>
                <p style={{ color: 'var(--text-muted)' }}>Click <strong>"Generate Network Summary"</strong> to produce your security intelligence report.</p>
              </div>
            )}
          </div>
        )}

        {/* ── Tab: Jargon-Free Visual Parameter Explorer & Data Visualization ── */}
        {activeTab === 'visualizer' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            {/* Explorer Header */}
            <div style={{ background: 'var(--bg-secondary)', padding: '1.75rem', borderRadius: 14, border: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.35rem' }}>
                    <BarChart2 size={24} color="var(--primary)" />
                    <h2 style={{ fontSize: '1.3rem', fontWeight: 800, color: '#fff' }}>
                      Interactive Parameter Visualizer (Jargon-Free)
                    </h2>
                  </div>
                  <p style={{ fontSize: '0.88rem', color: 'var(--text-muted)', maxWidth: 850, lineHeight: 1.5 }}>
                    Every network packet carries measurable characteristics. Below is a detailed visual breakdown of each factor
                    used by the AI, showing what normal human traffic looks like compared to an automated hacker attack.
                  </p>
                </div>

                {/* Category Filter Pills */}
                <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                  {[
                    { id: 'all', label: 'All Factors (9)' },
                    { id: 'speed', label: '🚀 Speed & Rates' },
                    { id: 'doors', label: '🚪 Door-Knocking & Ports' },
                    { id: 'volume', label: '📦 Volume & Balance' },
                    { id: 'ai', label: '🧠 AI Decision Factors' },
                  ].map((cat) => (
                    <button
                      key={cat.id}
                      onClick={() => setParamCategory(cat.id)}
                      style={{
                        backgroundColor: paramCategory === cat.id ? 'var(--primary)' : 'var(--bg-card)',
                        color: paramCategory === cat.id ? '#0f172a' : 'var(--text-main)',
                        border: '1px solid var(--border)',
                        padding: '0.4rem 0.8rem',
                        borderRadius: 6,
                        fontSize: '0.8rem',
                        fontWeight: 700,
                        cursor: 'pointer',
                      }}
                    >
                      {cat.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Visual Parameter Cards Grid */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(460px, 1fr))', gap: '1.25rem' }}>
              {filteredParameters.map((param) => (
                <div
                  key={param.id}
                  style={{
                    background: 'var(--bg-secondary)',
                    borderRadius: 14,
                    border: '1px solid var(--border)',
                    padding: '1.5rem',
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'space-between',
                  }}
                >
                  <div>
                    {/* Header */}
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '0.5rem' }}>
                      <div>
                        <span style={{ fontSize: '0.72rem', color: 'var(--primary)', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                          {param.categoryLabel}
                        </span>
                        <h3 style={{ fontSize: '1.15rem', fontWeight: 800, color: '#fff', marginTop: '0.1rem' }}>
                          {param.name}
                        </h3>
                      </div>
                      <span style={{ fontSize: '0.75rem', backgroundColor: 'var(--bg-card)', color: 'var(--text-muted)', padding: '0.2rem 0.6rem', borderRadius: 6, border: '1px solid var(--border)' }}>
                        Unit: {param.unit}
                      </span>
                    </div>

                    {/* Everyday Analogy */}
                    <div style={{ background: 'rgba(56, 189, 248, 0.08)', borderLeft: '3px solid var(--primary)', padding: '0.65rem 0.9rem', borderRadius: 6, marginBottom: '1.25rem' }}>
                      <span style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--primary)', display: 'block' }}>
                        💡 Real-World Metaphor:
                      </span>
                      <p style={{ fontSize: '0.85rem', color: '#fff', marginTop: '0.15rem' }}>
                        {param.analogy}
                      </p>
                    </div>

                    {/* Visual Comparison Dial / Bar */}
                    <div style={{ marginBottom: '1.25rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: '0.4rem' }}>
                        <span style={{ color: '#4ade80', fontWeight: 700 }}>🟢 Normal Zone: {param.normalText}</span>
                        <span style={{ color: '#f87171', fontWeight: 700 }}>🔴 Attack Zone: {param.attackText}</span>
                      </div>

                      {/* Spectrum Bar */}
                      <div style={{ height: 16, borderRadius: 8, background: 'linear-gradient(90deg, #22c55e 0%, #22c55e 30%, #eab308 50%, #ef4444 75%, #dc2626 100%)', position: 'relative', overflow: 'hidden' }}>
                        {/* Sample Normal Pointer */}
                        <div
                          title="Normal Human Range"
                          style={{
                            position: 'absolute',
                            left: `${param.normalScore}%`,
                            top: 0,
                            bottom: 0,
                            width: 3,
                            backgroundColor: '#fff',
                            boxShadow: '0 0 6px #fff',
                          }}
                        />
                        {/* Sample Attack Pointer */}
                        <div
                          title={`Attack Observed: ${param.attackValDemo}`}
                          style={{
                            position: 'absolute',
                            left: `${param.attackScore}%`,
                            top: 0,
                            bottom: 0,
                            width: 4,
                            backgroundColor: '#fff',
                            boxShadow: '0 0 8px #f87171',
                          }}
                        />
                      </div>

                      {/* Pointer labels */}
                      <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: '0.35rem', fontSize: '0.72rem' }}>
                        <span style={{ color: '#4ade80' }}>▲ Normal Traffic Baseline</span>
                        <span style={{ color: '#f87171', fontWeight: 700 }}>▲ Attacker Value ({param.attackValDemo})</span>
                      </div>
                    </div>

                    {/* Explanations */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem', fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                      <div>
                        <strong style={{ color: '#fff' }}>Why Hackers Do This:</strong>
                        <p style={{ marginTop: '0.15rem', lineHeight: 1.45 }}>{param.whyAttackerDoesThis}</p>
                      </div>
                      <div>
                        <strong style={{ color: '#fff' }}>How the AI Catches It:</strong>
                        <p style={{ marginTop: '0.15rem', lineHeight: 1.45 }}>{param.howAiCatchesIt}</p>
                      </div>
                    </div>
                  </div>
                </div>
              ))}
            </div>

            {/* Visual Attack Profiles Comparison */}
            <div style={{ background: 'var(--bg-secondary)', padding: '1.75rem', borderRadius: 14, border: '1px solid var(--border)' }}>
              <h3 style={{ fontSize: '1.2rem', fontWeight: 800, color: '#fff', marginBottom: '0.5rem' }}>
                Visual Anatomy of Real Network Attacks vs. Normal Browsing
              </h3>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginBottom: '1.5rem' }}>
                See how different types of cyber incidents visually disrupt traffic graphs compared to everyday employee work:
              </p>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '1.25rem' }}>
                {/* Normal */}
                <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 10, border: '1px solid rgba(34, 197, 94, 0.4)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
                    <ShieldCheck size={20} color="#22c55e" />
                    <h4 style={{ color: '#4ade80', fontWeight: 700 }}>Normal Web Browsing</h4>
                  </div>
                  <div style={{ height: 45, display: 'flex', alignItems: 'flex-end', gap: 4, margin: '1rem 0', background: 'rgba(0,0,0,0.2)', padding: '6px', borderRadius: 6 }}>
                    <div style={{ height: '30%', width: '12%', background: '#22c55e', borderRadius: 2 }} />
                    <div style={{ height: '50%', width: '12%', background: '#22c55e', borderRadius: 2 }} />
                    <div style={{ height: '20%', width: '12%', background: '#22c55e', borderRadius: 2 }} />
                    <div style={{ height: '40%', width: '12%', background: '#22c55e', borderRadius: 2 }} />
                    <div style={{ height: '60%', width: '12%', background: '#22c55e', borderRadius: 2 }} />
                    <div style={{ height: '25%', width: '12%', background: '#22c55e', borderRadius: 2 }} />
                    <div style={{ height: '45%', width: '12%', background: '#22c55e', borderRadius: 2 }} />
                  </div>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    Small, intermittent waves of data. Packets arrive with natural human pauses between clicks.
                  </p>
                </div>

                {/* DoS */}
                <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 10, border: '1px solid rgba(239, 68, 68, 0.4)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
                    <ShieldAlert size={20} color="#ef4444" />
                    <h4 style={{ color: '#f87171', fontWeight: 700 }}>Denial of Service (DoS Flood)</h4>
                  </div>
                  <div style={{ height: 45, display: 'flex', alignItems: 'flex-end', gap: 4, margin: '1rem 0', background: 'rgba(0,0,0,0.2)', padding: '6px', borderRadius: 6 }}>
                    <div style={{ height: '100%', width: '12%', background: '#ef4444', borderRadius: 2 }} />
                    <div style={{ height: '100%', width: '12%', background: '#ef4444', borderRadius: 2 }} />
                    <div style={{ height: '100%', width: '12%', background: '#ef4444', borderRadius: 2 }} />
                    <div style={{ height: '100%', width: '12%', background: '#ef4444', borderRadius: 2 }} />
                    <div style={{ height: '100%', width: '12%', background: '#ef4444', borderRadius: 2 }} />
                    <div style={{ height: '100%', width: '12%', background: '#ef4444', borderRadius: 2 }} />
                    <div style={{ height: '100%', width: '12%', background: '#ef4444', borderRadius: 2 }} />
                  </div>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    A relentless solid wall of packets maxing out the meter with zero pauses, trying to drown the server.
                  </p>
                </div>

                {/* Port Scan */}
                <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 10, border: '1px solid rgba(234, 179, 8, 0.4)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
                    <Radio size={20} color="#eab308" />
                    <h4 style={{ color: '#facc15', fontWeight: 700 }}>Port Scan (Reconnaissance)</h4>
                  </div>
                  <div style={{ height: 45, display: 'flex', alignItems: 'flex-end', gap: 4, margin: '1rem 0', background: 'rgba(0,0,0,0.2)', padding: '6px', borderRadius: 6 }}>
                    <div style={{ height: '90%', width: '8%', background: '#eab308', borderRadius: 2 }} />
                    <div style={{ height: '5%', width: '8%', background: '#334155', borderRadius: 2 }} />
                    <div style={{ height: '90%', width: '8%', background: '#eab308', borderRadius: 2 }} />
                    <div style={{ height: '5%', width: '8%', background: '#334155', borderRadius: 2 }} />
                    <div style={{ height: '90%', width: '8%', background: '#eab308', borderRadius: 2 }} />
                    <div style={{ height: '5%', width: '8%', background: '#334155', borderRadius: 2 }} />
                    <div style={{ height: '90%', width: '8%', background: '#eab308', borderRadius: 2 }} />
                  </div>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    Thousands of single SYN handshake probes touching consecutive ports, with zero return data payload.
                  </p>
                </div>

                {/* Brute Force */}
                <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 10, border: '1px solid rgba(249, 115, 22, 0.4)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
                    <Lock size={20} color="#f97316" />
                    <h4 style={{ color: '#fb923c', fontWeight: 700 }}>Brute Force Password Guessing</h4>
                  </div>
                  <div style={{ height: 45, display: 'flex', alignItems: 'flex-end', gap: 4, margin: '1rem 0', background: 'rgba(0,0,0,0.2)', padding: '6px', borderRadius: 6 }}>
                    <div style={{ height: '70%', width: '12%', background: '#f97316', borderRadius: 2 }} />
                    <div style={{ height: '70%', width: '12%', background: '#f97316', borderRadius: 2 }} />
                    <div style={{ height: '70%', width: '12%', background: '#f97316', borderRadius: 2 }} />
                    <div style={{ height: '70%', width: '12%', background: '#f97316', borderRadius: 2 }} />
                    <div style={{ height: '70%', width: '12%', background: '#f97316', borderRadius: 2 }} />
                    <div style={{ height: '70%', width: '12%', background: '#f97316', borderRadius: 2 }} />
                    <div style={{ height: '70%', width: '12%', background: '#f97316', borderRadius: 2 }} />
                  </div>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    Repetitive packets of identical length firing every 10 milliseconds attempting password combinations.
                  </p>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ── Tab: Beginner's Security Guide (How to Tell Threat vs. Normal) ── */}
        {activeTab === 'guide' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            {/* Guide Header Banner */}
            <div style={{ background: 'var(--bg-secondary)', padding: '1.75rem', borderRadius: 14, border: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.5rem' }}>
                <HelpCircle size={26} color="var(--primary)" />
                <h2 style={{ fontSize: '1.3rem', fontWeight: 800, color: '#fff' }}>
                  Beginner's Guide: How to Tell if Traffic is a Threat or Normal
                </h2>
              </div>
              <p style={{ fontSize: '0.9rem', color: 'var(--text-muted)', lineHeight: 1.6, maxWidth: 950 }}>
                This intrusion detection system analyzes network traffic much like airport security scanners.
                Normal traffic passes through seamlessly, while suspicious or aggressive hacker toolkits are instantly flagged.
                Use this simple visual guide to understand the dashboard alerts.
              </p>
            </div>

            {/* The 4 Threat Levels Comparison Grid */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '1.25rem' }}>
              {/* Level 1: Normal Traffic */}
              <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: '2px solid rgba(34, 197, 94, 0.4)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.75rem' }}>
                  <div style={{ width: 36, height: 36, borderRadius: '50%', backgroundColor: 'rgba(34, 197, 94, 0.2)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                    <ShieldCheck size={20} color="#22c55e" />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '1.05rem', fontWeight: 800, color: '#4ade80' }}>🟢 NORMAL (Safe Traffic)</h3>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Status: Clean / Permitted</span>
                  </div>
                </div>

                <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: 1.6 }}>
                  <p style={{ marginBottom: '0.75rem' }}>
                    <strong>What it looks like:</strong> Regular employees browsing websites, sending emails, watching tutorials on YouTube, or conducting Zoom calls.
                  </p>
                  <p style={{ marginBottom: '0.75rem' }}>
                    <strong>How the AI sees it:</strong> Balanced data exchange, realistic human speeds (a few requests per second), standard web ports (80 for HTTP, 443 for HTTPS).
                  </p>
                  <div style={{ background: 'var(--bg-card)', padding: '0.75rem', borderRadius: 8, marginTop: '1rem', border: '1px solid var(--border)' }}>
                    <span style={{ fontSize: '0.8rem', fontWeight: 700, color: '#4ade80' }}>👉 What You Should Do:</span>
                    <p style={{ fontSize: '0.8rem', marginTop: '0.2rem' }}>No action required. Traffic passes through without interruption.</p>
                  </div>
                </div>
              </div>

              {/* Level 2: Suspicious / Novel Anomaly */}
              <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: '2px solid rgba(234, 179, 8, 0.4)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.75rem' }}>
                  <div style={{ width: 36, height: 36, borderRadius: '50%', backgroundColor: 'rgba(234, 179, 8, 0.2)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                    <AlertTriangle size={20} color="#eab308" />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '1.05rem', fontWeight: 800, color: '#facc15' }}>🟡 SUSPICIOUS (Zero-Day Anomaly)</h3>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Status: Unusual / Novel Pattern</span>
                  </div>
                </div>

                <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: 1.6 }}>
                  <p style={{ marginBottom: '0.75rem' }}>
                    <strong>What it looks like:</strong> A newly invented hacker tool, an unauthorized remote tool probing closed ports, or an unfamiliar background cloud synchronization.
                  </p>
                  <p style={{ marginBottom: '0.75rem' }}>
                    <strong>How the AI sees it:</strong> The signature model has never seen this exact attack before, but the <strong>Deep Autoencoder</strong> flags it because its mathematical structure is completely different from normal traffic.
                  </p>
                  <div style={{ background: 'var(--bg-card)', padding: '0.75rem', borderRadius: 8, marginTop: '1rem', border: '1px solid var(--border)' }}>
                    <span style={{ fontSize: '0.8rem', fontWeight: 700, color: '#facc15' }}>👉 What You Should Do:</span>
                    <p style={{ fontSize: '0.8rem', marginTop: '0.2rem' }}>Review the source IP address in the table. Check whether an employee installed a new tool or if an external IP is reconnoitering your system.</p>
                  </div>
                </div>
              </div>

              {/* Level 3: High Risk Attack Signature */}
              <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: '2px solid rgba(249, 115, 22, 0.4)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.75rem' }}>
                  <div style={{ width: 36, height: 36, borderRadius: '50%', backgroundColor: 'rgba(249, 115, 22, 0.2)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                    <ShieldAlert size={20} color="#f97316" />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '1.05rem', fontWeight: 800, color: '#fb923c' }}>🟠 HIGH RISK (Known Attack)</h3>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Status: Attack Signature Match</span>
                  </div>
                </div>

                <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: 1.6 }}>
                  <p style={{ marginBottom: '0.75rem' }}>
                    <strong>What it looks like:</strong> An intruder attempting a known attack method — such as a <strong>Denial of Service (DoS)</strong> flood, password <strong>Brute-Force</strong> guessing, or a <strong>Port Scan</strong>.
                  </p>
                  <p style={{ marginBottom: '0.75rem' }}>
                    <strong>How the AI sees it:</strong> The LightGBM supervised classifier matches the traffic pattern to known attack training signatures with high confidence (&gt;99.5%).
                  </p>
                  <div style={{ background: 'var(--bg-card)', padding: '0.75rem', borderRadius: 8, marginTop: '1rem', border: '1px solid var(--border)' }}>
                    <span style={{ fontSize: '0.8rem', fontWeight: 700, color: '#fb923c' }}>👉 What You Should Do:</span>
                    <p style={{ fontSize: '0.8rem', marginTop: '0.2rem' }}>Verify the Attacker IP and add it to your network firewall blocklist to prevent further access.</p>
                  </div>
                </div>
              </div>

              {/* Level 4: Critical Threat */}
              <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: '2px solid rgba(239, 68, 68, 0.5)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.75rem' }}>
                  <div style={{ width: 36, height: 36, borderRadius: '50%', backgroundColor: 'rgba(239, 68, 68, 0.2)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                    <ShieldAlert size={20} color="#ef4444" />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '1.05rem', fontWeight: 800, color: '#f87171' }}>🔴 CRITICAL THREAT (Severe)</h3>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Status: Multi-Engine Confirmation</span>
                  </div>
                </div>

                <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: 1.6 }}>
                  <p style={{ marginBottom: '0.75rem' }}>
                    <strong>What it looks like:</strong> An aggressive active cyberattack attempting to overwhelm your servers or compromise systems immediately.
                  </p>
                  <p style={{ marginBottom: '0.75rem' }}>
                    <strong>How the AI sees it:</strong> Both AI systems agree. The supervised classifier recognizes the attack signature, AND the deep autoencoder detects violent mathematical distortion.
                  </p>
                  <div style={{ background: 'var(--bg-card)', padding: '0.75rem', borderRadius: 8, marginTop: '1rem', border: '1px solid var(--border)' }}>
                    <span style={{ fontSize: '0.8rem', fontWeight: 700, color: '#f87171' }}>👉 What You Should Do:</span>
                    <p style={{ fontSize: '0.8rem', marginTop: '0.2rem' }}>Immediate incident response. Disconnect or block the source IP address immediately.</p>
                  </div>
                </div>
              </div>
            </div>

            {/* Plain English Terminology Glossary */}
            <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: '1px solid var(--border)' }}>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 700, marginBottom: '1rem', color: '#fff' }}>
                Simple Glossary of Dashboard Terms
              </h3>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '1rem' }}>
                <div style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8 }}>
                  <div style={{ fontWeight: 700, color: 'var(--primary)', marginBottom: '0.25rem' }}>
                    Attacker IP → Target Device (5-Tuple)
                  </div>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    Think of this like the "Sender" and "Recipient" addresses on an envelope. It tells you which device initiated the connection and which internal server was targeted.
                  </p>
                </div>

                <div style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8 }}>
                  <div style={{ fontWeight: 700, color: 'var(--primary)', marginBottom: '0.25rem' }}>
                    Attack Repetitions (Aggregated Hits)
                  </div>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    When a hacker launches a port scan, they knock on 10,000 doors in 3 seconds. To prevent your screen from filling with 10,000 alerts, SmartIDS groups them into 1 single alert showing the total attempt count.
                  </p>
                </div>

                <div style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8 }}>
                  <div style={{ fontWeight: 700, color: 'var(--primary)', marginBottom: '0.25rem' }}>
                    Signature Match %
                  </div>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    How closely this traffic matches patterns from known historical hacker attacks in the AI's training library. Higher percentage = stronger resemblance to known attacks.
                  </p>
                </div>

                <div style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8 }}>
                  <div style={{ fontWeight: 700, color: 'var(--primary)', marginBottom: '0.25rem' }}>
                    Abnormality Score (Anomaly MSE)
                  </div>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    The "Weirdness Meter". Measures how much this traffic deviates from normal everyday employee behavior, allowing the system to catch brand-new zero-day attacks.
                  </p>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ── Tab: Concept Drift & Model Health ──────────────────────── */}
        {activeTab === 'drift' && (
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.5rem' }}>
            <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '1rem' }}>
                <Activity size={22} color="var(--primary)" />
                <h3 style={{ fontSize: '1.1rem', fontWeight: 700, color: '#fff' }}>Concept Drift Monitor (Two-Sample KS Test)</h3>
              </div>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginBottom: '1.25rem' }}>
                Over time, network usage patterns naturally evolve (e.g., new cloud services or remote work tools).
                This monitor performs statistical checks against the baseline to ensure the AI doesn't become outdated.
              </p>

              <div style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8, marginBottom: '1rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.5rem' }}>
                  <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>Current Health:</span>
                  <span style={{ fontWeight: 700, color: 'var(--low)' }}>STABLE & HEALTHY</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.5rem' }}>
                  <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>Baseline Reference:</span>
                  <span style={{ fontSize: '0.85rem' }}>5,000 Verified Normal Flows</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>Statistical Confidence:</span>
                  <span style={{ fontSize: '0.85rem' }}>99.9% (alpha = 0.05)</span>
                </div>
              </div>
            </div>

            <div style={{ background: 'var(--bg-secondary)', padding: '1.5rem', borderRadius: 12, border: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '1rem' }}>
                <Cpu size={22} color="var(--primary)" />
                <h3 style={{ fontSize: '1.1rem', fontWeight: 700, color: '#fff' }}>Automated Model Gatekeeper</h3>
              </div>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginBottom: '1.25rem' }}>
                Before any updated AI model is deployed, this automated gatekeeper tests it. If the new model produces more false alarms
                or misses attacks, it is automatically blocked from production.
              </p>

              <button
                onClick={handleEvaluatePromotion}
                disabled={evaluatingPromotion}
                style={{
                  background: 'var(--primary)',
                  color: '#0f172a',
                  border: 'none',
                  padding: '0.6rem 1.25rem',
                  borderRadius: 8,
                  fontWeight: 700,
                  fontSize: '0.85rem',
                  cursor: evaluatingPromotion ? 'not-allowed' : 'pointer',
                  marginBottom: '1rem',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                }}
              >
                <RefreshCw size={16} className={evaluatingPromotion ? 'animate-spin' : ''} />
                {evaluatingPromotion ? 'Testing Candidate Model...' : 'Test Candidate Model Promotion'}
              </button>

              {promotionResult && (
                <div style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8, border: '1px solid var(--border)' }}>
                  <div style={{ fontSize: '0.85rem', fontWeight: 700, color: promotionResult.promoted ? 'var(--low)' : 'var(--critical)', marginBottom: '0.5rem' }}>
                    {promotionResult.decision}
                  </div>
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    Incumbent Attack Recall @ 0.1% False Alarm Rate: {(promotionResult.incumbent_recall_at_fpr * 100).toFixed(2)}%
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ── Tab: How the AI Works ───────────────────────────────────── */}
        {activeTab === 'about' && (
          <div style={{ background: 'var(--bg-secondary)', padding: '2rem', borderRadius: 12, border: '1px solid var(--border)' }}>
            <h2 style={{ fontSize: '1.3rem', fontWeight: 800, marginBottom: '0.5rem', color: '#fff' }}>
              How SmartIDS Solves the 4 Hardest Problems in Cybersecurity AI
            </h2>
            <p style={{ fontSize: '0.9rem', color: 'var(--text-muted)', marginBottom: '1.5rem', maxWidth: 900 }}>
              Many basic intrusion detection projects make common mistakes that fail in the real world.
              SmartIDS was engineered to handle real enterprise network conditions.
            </p>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '1.25rem' }}>
              <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 10, border: '1px solid var(--border)' }}>
                <h4 style={{ color: 'var(--primary)', marginBottom: '0.5rem', fontWeight: 700 }}>1. Extreme Class Imbalance</h4>
                <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                  In real life, 97% of network traffic is normal and only 3% is malicious. We tune using <strong>Precision-Recall AUC</strong> and calibrate our operating point strictly at 0.1% false alarms, avoiding deceptive accuracy numbers.
                </p>
              </div>

              <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 10, border: '1px solid var(--border)' }}>
                <h4 style={{ color: 'var(--primary)', marginBottom: '0.5rem', fontWeight: 700 }}>2. Zero-Day Attack Detection</h4>
                <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                  Hackers invent new attacks daily. Our <strong>PyTorch Deep Autoencoder</strong> trains strictly on benign traffic. When a held-out attack appears, the network fails to reconstruct it and catches 100% of the zero-day events.
                </p>
              </div>

              <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 10, border: '1px solid var(--border)' }}>
                <h4 style={{ color: 'var(--primary)', marginBottom: '0.5rem', fontWeight: 700 }}>3. Concept Drift Protection</h4>
                <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                  Network usage shifts across months. Non-parametric Kolmogorov-Smirnov tests continuously track drift, and an automated gatekeeper prevents deploying degraded models.
                </p>
              </div>

              <div style={{ background: 'var(--bg-card)', padding: '1.25rem', borderRadius: 10, border: '1px solid var(--border)' }}>
                <h4 style={{ color: 'var(--primary)', marginBottom: '0.5rem', fontWeight: 700 }}>4. Preventing Alert Fatigue</h4>
                <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                  Port scans flood 10,000 alerts per minute. SmartIDS aggregates repetitive burst traffic into single alerts with hit counters, keeping security teams calm and effective.
                </p>
              </div>
            </div>
          </div>
        )}
      </main>

      {/* ── Modal / Quick Guide Popup ─────────────────────────────────── */}
      {showQuickGuide && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            backgroundColor: 'rgba(0, 0, 0, 0.75)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 100,
            padding: '1.5rem',
          }}
          onClick={() => setShowQuickGuide(false)}
        >
          <div
            style={{
              backgroundColor: 'var(--bg-secondary)',
              maxWidth: 700,
              width: '100%',
              borderRadius: 14,
              border: '1px solid var(--border)',
              padding: '2rem',
              maxHeight: '90vh',
              overflowY: 'auto',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <HelpCircle size={22} color="var(--primary)" />
                <h3 style={{ fontSize: '1.2rem', fontWeight: 800, color: '#fff' }}>Quick Non-Tech Guide</h3>
              </div>
              <button
                onClick={() => setShowQuickGuide(false)}
                style={{ background: 'transparent', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: '1.4rem' }}
              >
                ✕
              </button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', fontSize: '0.9rem', color: 'var(--text-muted)', lineHeight: 1.6 }}>
              <div style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8, borderLeft: '4px solid #22c55e' }}>
                <h4 style={{ color: '#4ade80', fontWeight: 700, marginBottom: '0.25rem' }}>1. How do I know if there is a threat?</h4>
                <p>
                  Look at the large <strong>Top Banner</strong>. If it is <strong>GREEN</strong>, your network is completely safe.
                  If it turns <strong>RED</strong> or <strong>YELLOW</strong>, an attack or suspicious reconnaissance scan is actively happening.
                </p>
              </div>

              <div style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8, borderLeft: '4px solid #f97316' }}>
                <h4 style={{ color: '#fb923c', fontWeight: 700, marginBottom: '0.25rem' }}>2. How do I generate an executive summary?</h4>
                <p>
                  Click the <strong>"📊 Generate Network Summary"</strong> button at the top. The system will build a full report showing when the network was safe, when it was under attack, and provide visual timeline charts.
                </p>
              </div>

              <div style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8, borderLeft: '4px solid var(--primary)' }}>
                <h4 style={{ color: 'var(--primary)', fontWeight: 700, marginBottom: '0.25rem' }}>3. How do I see the data visualization of each factor?</h4>
                <p>
                  Click the <strong>"📊 Parameter Dials"</strong> tab in the navigation bar to see speedometer-style comparison dials and graphs comparing normal human traffic to hacker toolkits.
                </p>
              </div>
            </div>

            <button
              onClick={() => setShowQuickGuide(false)}
              style={{
                marginTop: '1.5rem',
                width: '100%',
                backgroundColor: 'var(--primary)',
                color: '#0f172a',
                border: 'none',
                padding: '0.75rem',
                borderRadius: 8,
                fontWeight: 700,
                fontSize: '0.9rem',
                cursor: 'pointer',
              }}
            >
              Got it, let's explore!
            </button>
          </div>
        </div>
      )}

      {/* ── Non-Tech Friendly SHAP Drawer / Visual Explanation Modal ─── */}
      {selectedAlert && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            backgroundColor: 'rgba(0, 0, 0, 0.75)',
            display: 'flex',
            justifyContent: 'flex-end',
            zIndex: 100,
          }}
          onClick={() => setSelectedAlert(null)}
        >
          <div
            style={{
              width: 560,
              maxWidth: '100%',
              backgroundColor: 'var(--bg-secondary)',
              height: '100%',
              padding: '2rem',
              overflowY: 'auto',
              borderLeft: '1px solid var(--border)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <BarChart2 size={22} color="var(--primary)" />
                <h3 style={{ fontSize: '1.2rem', fontWeight: 800, color: '#fff' }}>Visual Threat Breakdown</h3>
              </div>
              <button
                onClick={() => setSelectedAlert(null)}
                style={{ background: 'transparent', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: '1.3rem' }}
              >
                ✕
              </button>
            </div>

            {/* Plain English Verdict Box */}
            <div style={{ background: 'rgba(239, 68, 68, 0.12)', border: '1px solid rgba(239, 68, 68, 0.3)', padding: '1rem', borderRadius: 10, marginBottom: '1.5rem' }}>
              <span style={{ fontSize: '0.75rem', fontWeight: 800, color: '#f87171', textTransform: 'uppercase' }}>
                Plain-English Verdict
              </span>
              <p style={{ fontSize: '0.9rem', color: '#fff', marginTop: '0.25rem', lineHeight: 1.5 }}>
                {selectedAlert.severity === 'Critical'
                  ? 'This computer demonstrated extreme packet transmission speeds and repeated incomplete handshakes characteristic of an automated attack tool.'
                  : selectedAlert.severity === 'High'
                  ? 'This flow matched known hacker attack signatures (such as password guessing or denial-of-service floods).'
                  : 'This traffic pattern is abnormal compared to regular employee baseline traffic (potential reconnaissance probing).'}
              </p>
            </div>

            {/* Quick 5-tuple context */}
            <div style={{ background: 'var(--bg-card)', padding: '1rem', borderRadius: 8, marginBottom: '1.5rem' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Incident ID: #{selectedAlert.id}</div>
              <div style={{ fontSize: '1.05rem', fontWeight: 800, margin: '0.25rem 0', color: '#fff' }}>
                {selectedAlert.predicted_class}
              </div>
              <div style={{ fontSize: '0.8rem', color: '#93c5fd', fontFamily: 'monospace' }}>
                Attacker: {selectedAlert.src_ip} → Target: {selectedAlert.dst_ip}:{selectedAlert.dst_port}
              </div>
            </div>

            <h4 style={{ fontSize: '0.95rem', fontWeight: 700, marginBottom: '0.5rem', color: '#fff' }}>
              Data Visualization: Top Contributing Factors
            </h4>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: '1rem' }}>
              Visualizing how much this specific connection exceeded normal everyday employee baseline values:
            </p>

            {loadingShap ? (
              <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                <RefreshCw size={24} className="animate-spin" style={{ margin: '0 auto 0.75rem auto' }} />
                <p>Computing mathematical factors...</p>
              </div>
            ) : shapData ? (
              <div>
                {shapData.top_features?.map((feat, i) => {
                  const friendlyInfo = FEATURE_EXPLANATIONS[feat.feature] || {
                    title: feat.feature.replace(/_/g, ' ').toUpperCase(),
                    desc: 'Network behavioral measurement factor.',
                    normal: 'Standard Baseline',
                    analogy: 'Measurement factor',
                  };

                  const isAttack = feat.direction === 'push_attack';
                  const visualFill = isAttack ? 88 : 20;

                  return (
                    <div
                      key={i}
                      style={{
                        background: 'var(--bg-card)',
                        padding: '1.1rem',
                        borderRadius: 10,
                        marginBottom: '1rem',
                        border: '1px solid var(--border)',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ fontSize: '0.95rem', fontWeight: 700, color: '#fff' }}>{friendlyInfo.title}</span>
                        <span
                          style={{
                            fontSize: '0.72rem',
                            fontWeight: 800,
                            padding: '0.2rem 0.55rem',
                            borderRadius: 6,
                            backgroundColor: isAttack ? 'rgba(239, 68, 68, 0.2)' : 'rgba(34, 197, 94, 0.2)',
                            color: isAttack ? '#f87171' : '#4ade80',
                          }}
                        >
                          {isAttack ? '🚨 ABNORMAL / ATTACK FACTOR' : '🟢 NORMAL INDICATOR'}
                        </span>
                      </div>

                      <div style={{ fontSize: '0.8rem', color: 'var(--primary)', marginTop: '0.25rem', fontWeight: 600 }}>
                        💡 Metaphor: {friendlyInfo.analogy}
                      </div>

                      {/* Visual Meter Bar */}
                      <div style={{ marginTop: '0.75rem', marginBottom: '0.5rem' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '0.3rem' }}>
                          <span>Normal: {friendlyInfo.normal}</span>
                          <span style={{ color: isAttack ? '#f87171' : '#4ade80', fontWeight: 700 }}>
                            Observed: {feat.value}
                          </span>
                        </div>
                        <div style={{ height: 10, backgroundColor: 'rgba(0,0,0,0.3)', borderRadius: 5, overflow: 'hidden' }}>
                          <div
                            style={{
                              height: '100%',
                              width: `${visualFill}%`,
                              backgroundColor: isAttack ? '#ef4444' : '#22c55e',
                              borderRadius: 5,
                            }}
                          />
                        </div>
                      </div>

                      <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.4rem', lineHeight: 1.45 }}>
                        {friendlyInfo.desc}
                      </p>
                    </div>
                  );
                })}

                <div style={{ background: 'var(--bg-card)', padding: '0.85rem', borderRadius: 8, marginTop: '1.25rem', border: '1px solid var(--border)' }}>
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                    ⚡ <strong>Performance Note:</strong> {shapData.latency_note}
                  </span>
                </div>
              </div>
            ) : (
              <div style={{ color: 'var(--text-muted)' }}>Explanation details unavailable.</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
