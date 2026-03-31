import { useState, useEffect } from 'react'
import axios from 'axios'
import { LineChart, Line, PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from 'recharts'
import AttackSimulator from './components/AttackSimulator'

const API_BASE_URL = 'http://127.0.0.1:8000/api/v1'
const REFRESH_INTERVAL = 5000 // 5 seconds
const API_TIMEOUT = 30000 // 30 seconds timeout for API requests (increased for initial load)

// Create axios instance with timeout
const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: API_TIMEOUT,
})

function App() {
  const [activeTab, setActiveTab] = useState('dashboard')
  const [riskData, setRiskData] = useState(null)
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [lastUpdate, setLastUpdate] = useState(null)
  const [backendReady, setBackendReady] = useState(false)
  const [riskHistory, setRiskHistory] = useState([])

  const fetchLiveRisk = async () => {
    try {
      console.log('Fetching live risk data...')
      const response = await apiClient.get('/live-risk?source_ip=0.0.0.0&include_explanation=true')
      console.log('Live risk data received:', response.data)
      setRiskData(response.data)
      setError(null)
      setBackendReady(true)
      setLastUpdate(new Date())
      
      // Update risk history for trending chart
      setRiskHistory(prev => {
        const updated = [...prev, {
          time: new Date().toLocaleTimeString(),
          network: (response.data?.network?.risk_score || 0) * 100,
          log: (response.data?.logs?.risk_score || 0) * 100,
          threat: (response.data?.threat?.risk_score || 0) * 100,
          final: (response.data?.fusion?.final_risk || 0) * 100
        }]
        // Keep only last 20 entries for chart
        return updated.slice(-20)
      })
    } catch (err) {
      // Distinguish between connection errors and timeouts
      if (err.code === 'ECONNABORTED') {
        setError('Backend request timed out. Server may be initializing or overloaded.')
      } else if (!err.response) {
        setError('Cannot connect to backend. Is the FastAPI server running on port 8000?')
      } else {
        setError(`Backend error (${err.response.status}): ${err.response.data?.detail || 'Unknown error'}`)
      }
      setBackendReady(false)
      console.error('Error fetching live risk:', err.message)
    } finally {
      setLoading(false)
    }
  }

  const fetchAlerts = async () => {
    try {
      const response = await apiClient.get('/alerts?limit=10')
      setAlerts(response.data.alerts || [])
    } catch (err) {
      console.error('Error fetching alerts:', err.message)
      // Don't set error state for alerts - they're secondary
    }
  }

  useEffect(() => {
    // Initial fetch
    fetchLiveRisk()
    fetchAlerts()

    // Set up auto-refresh only if backend is ready
    const interval = setInterval(() => {
      if (backendReady || !loading) {
        fetchLiveRisk()
        fetchAlerts()
      }
    }, REFRESH_INTERVAL)

    return () => clearInterval(interval)
  }, [backendReady, loading])

  const getRiskColor = (risk) => {
    if (risk < 0.3) return 'text-green-400'
    if (risk < 0.6) return 'text-yellow-400'
    return 'text-red-400'
  }

  const getRiskBgColor = (risk) => {
    if (risk < 0.3) return 'bg-green-500/20 border-green-500'
    if (risk < 0.6) return 'bg-yellow-500/20 border-yellow-500'
    return 'bg-red-500/20 border-red-500'
  }

  const getRiskStatus = (risk) => {
    if (risk < 0.3) return 'SAFE'
    if (risk < 0.6) return 'WARNING'
    return 'CRITICAL'
  }

  const getRiskStatusColor = (risk) => {
    if (risk < 0.3) return 'bg-green-500'
    if (risk < 0.6) return 'bg-yellow-500'
    return 'bg-red-500'
  }

  // Prepare protocol distribution data
  const getProtocolChartData = () => {
    if (!riskData?.network?.features?.protocol_distribution) return []
    const dist = riskData.network.features.protocol_distribution
    const colors = ['#3b82f6', '#8b5cf6', '#ec4899', '#f59e0b', '#10b981', '#06b6d4', '#6366f1']
    const data = Object.entries(dist)
      .map(([name, value], idx) => ({
        name: name.toUpperCase(),
        value: parseFloat((value * 100).toFixed(1)),
        percentage: (value * 100).toFixed(1),
        fill: colors[idx % colors.length]
      }))
      .filter(entry => entry.value > 0)
      .sort((a, b) => b.value - a.value)
    return data
  }

  // Prepare risk component data for bar chart
  const getRiskComponentData = () => {
    if (!riskData) return []
    return [
      {
        name: 'Network',
        risk: (riskData?.network?.risk_score || 0) * 100,
        fill: '#3b82f6'
      },
      {
        name: 'Logs',
        risk: (riskData?.logs?.risk_score || 0) * 100,
        fill: '#8b5cf6'
      },
      {
        name: 'Threat',
        risk: (riskData?.threat?.risk_score || 0) * 100,
        fill: '#f43f5e'
      },
      {
        name: 'Final',
        risk: (riskData?.fusion?.final_risk || 0) * 100,
        fill: '#fbbf24'
      }
    ]
  }

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-900 flex items-center justify-center">
        <div className="text-center">
          <div className="inline-block animate-spin rounded-full h-16 w-16 border-t-2 border-b-2 border-blue-500"></div>
          <p className="mt-4 text-slate-400 text-lg">Connecting to Backend...</p>
          <p className="mt-1 text-slate-500 text-sm">This may take up to 30 seconds while ML models initialize</p>
          <button 
            onClick={() => {
              setLoading(false)
              setError('Manual override - showing dashboard')
            }}
            className="mt-6 bg-blue-500 hover:bg-blue-600 text-white font-semibold py-2 px-6 rounded transition text-sm"
          >
            Skip Loading & Show Dashboard
          </button>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="min-h-screen bg-slate-900 flex items-center justify-center p-4">
        <div className="bg-red-500/10 border border-red-500 rounded-lg p-8 max-w-md">
          <div className="flex items-center gap-3 mb-4">
            <svg className="w-8 h-8 text-red-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
            </svg>
            <h2 className="text-xl font-bold text-red-400">Backend Offline</h2>
          </div>
          <p className="text-slate-300 mb-4">{error}</p>
          <div className="space-y-2 text-sm text-slate-400 mb-6">
            <p>To start the backend, run:</p>
            <code className="block bg-slate-800 rounded p-2 text-slate-200 font-mono">
              python -m uvicorn main:app --reload
            </code>
          </div>
          <button 
            onClick={() => {
              setLoading(true)
              setError(null)
              fetchLiveRisk()
              fetchAlerts()
            }}
            className="w-full bg-red-500 hover:bg-red-600 text-white font-semibold py-2 px-4 rounded transition"
          >
            Retry Connection
          </button>
        </div>
      </div>
    )
  }

  const finalRisk = riskData?.fusion?.final_risk || 0
  const networkRisk = riskData?.network?.risk_score || 0
  const logRisk = riskData?.logs?.risk_score || 0
  const threatRisk = riskData?.threat?.risk_score || 0
  const logMonitorStatus = riskData?.logs?.monitor_status || {}
  const logMonitorMode = logMonitorStatus?.mode || 'unknown'
  const showLimitedModeBanner = logMonitorMode === 'limited' || logMonitorMode === 'unavailable'

  // If attack simulator is active, show it
  if (activeTab === 'simulator') {
    return (
      <div className="min-h-screen bg-slate-900">
        {/* Navigation */}
        <div className="bg-slate-800 border-b border-slate-700">
          <div className="max-w-7xl mx-auto px-6">
            <div className="flex items-center gap-6">
              <h1 className="text-xl font-bold bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent py-4">
                CEWS
              </h1>
              <nav className="flex gap-1">
                <button
                  onClick={() => setActiveTab('dashboard')}
                  className="px-4 py-4 text-sm font-medium text-slate-400 hover:text-white border-b-2 border-transparent hover:border-slate-500 transition"
                >
                  <span className="flex items-center gap-2">
                    <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
                    </svg>
                    Dashboard
                  </span>
                </button>
                <button
                  onClick={() => setActiveTab('simulator')}
                  className="px-4 py-4 text-sm font-medium text-white border-b-2 border-blue-500 transition"
                >
                  <span className="flex items-center gap-2">
                    <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 10V3L4 14h7v7l9-11h-7z" />
                    </svg>
                    Attack Simulator
                  </span>
                </button>
              </nav>
            </div>
          </div>
        </div>
        <AttackSimulator />
      </div>
    )
  }

  return (
    <div className="min-h-screen bg-slate-900 text-white">
      {/* Navigation */}
      <div className="bg-slate-800 border-b border-slate-700">
        <div className="max-w-7xl mx-auto px-6">
          <div className="flex items-center gap-6">
            <h1 className="text-xl font-bold bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent py-4">
              CEWS
            </h1>
            <nav className="flex gap-1">
              <button
                onClick={() => setActiveTab('dashboard')}
                className="px-4 py-4 text-sm font-medium text-white border-b-2 border-blue-500 transition"
              >
                <span className="flex items-center gap-2">
                  <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
                  </svg>
                  Dashboard
                </span>
              </button>
              <button
                onClick={() => setActiveTab('simulator')}
                className="px-4 py-4 text-sm font-medium text-slate-400 hover:text-white border-b-2 border-transparent hover:border-slate-500 transition"
              >
                <span className="flex items-center gap-2">
                  <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 10V3L4 14h7v7l9-11h-7z" />
                  </svg>
                  Attack Simulator
                </span>
              </button>
            </nav>
          </div>
        </div>
      </div>

      <div className="p-6">
      <div className="max-w-7xl mx-auto">
        {/* Header */}
        <div className="mb-8">
          <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
            <div>
              <h1 className="text-3xl md:text-4xl font-bold mb-2 bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent">
                Explainable Multimodal AI Framework for Early Cyberattack Warning
              </h1>
              <div className="flex flex-wrap items-center gap-3 text-sm text-slate-400">
                <div className="flex items-center gap-1">
                  <div className="w-2 h-2 bg-green-500 rounded-full animate-pulse"></div>
                  <span>Live Monitoring</span>
                </div>
                {lastUpdate && (
                  <span className="flex items-center gap-1">
                    <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
                    </svg>
                    {lastUpdate.toLocaleTimeString()}
                  </span>
                )}
              </div>
            </div>
            {!riskData?.is_ready && (
              <div className="inline-flex items-center gap-2 px-4 py-2 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                <svg className="w-4 h-4 animate-spin text-yellow-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                </svg>
                <span className="text-sm text-yellow-400 font-medium">Backend Initializing...</span>
              </div>
            )}
          </div>
        </div>

        {/* Main Risk Score */}
        <div className={`mb-8 p-6 md:p-8 rounded-xl border-2 ${getRiskBgColor(finalRisk)} backdrop-blur-sm`}>
          <div className="flex flex-col md:flex-row items-center md:items-center justify-between gap-6">
            <div className="text-center md:text-left">
              <h2 className="text-sm md:text-lg font-semibold text-slate-300 mb-2">Final Risk Score</h2>
              <div className={`text-6xl md:text-7xl font-bold ${getRiskColor(finalRisk)} tabular-nums`}>
                {(finalRisk * 100).toFixed(1)}%
              </div>
              <div className="mt-2 flex items-center gap-2 justify-center md:justify-start text-xs text-slate-400">
                <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M7 12l3-3 3 3 4-4M8 21l4-4 4 4M3 4h18M4 4h16v12a1 1 0 01-1 1H5a1 1 0 01-1-1V4z" />
                </svg>
                <span>Based on Network, Logs & Threat Intel</span>
              </div>
            </div>
            <div className="flex flex-col items-center md:items-end gap-3">
              <div className={`px-6 py-3 rounded-lg ${getRiskStatusColor(finalRisk)} text-white font-bold text-lg md:text-xl shadow-lg`}>
                {getRiskStatus(finalRisk)}
              </div>
              {riskData?.fusion?.alert && (
                <div className="flex items-center gap-1 text-sm text-slate-300 bg-slate-900/50 px-3 py-1 rounded-full">
                  <svg className="w-4 h-4 text-orange-400 animate-pulse" fill="currentColor" viewBox="0 0 20 20">
                    <path fillRule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7 4a1 1 0 11-2 0 1 1 0 012 0zm-1-9a1 1 0 00-1 1v4a1 1 0 102 0V6a1 1 0 00-1-1z" clipRule="evenodd" />
                  </svg>
                  Alert Generated
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Component Risk Scores */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
          {/* Network Risk */}
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-xl p-6 border border-slate-700">
            <div className="flex items-center gap-2 mb-3">
              <svg className="w-5 h-5 text-blue-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m2 6h-2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9V9z" />
              </svg>
              <h3 className="text-lg font-semibold text-slate-200">Network Risk</h3>
            </div>
            <div className={`text-4xl font-bold ${getRiskColor(networkRisk)}`}>
              {(networkRisk * 100).toFixed(1)}%
            </div>
            {riskData?.network?.features && (
              <div className="mt-4 space-y-1">
                {riskData.network.features.flow_count !== undefined && (
                  <div className="flex justify-between items-center text-xs">
                    <span className="text-slate-500">Active Flows</span>
                    <span className="text-slate-300 font-semibold">{riskData.network.features.flow_count}</span>
                  </div>
                )}
                {riskData.network.features.packet_count !== undefined && (
                  <div className="flex justify-between items-center text-xs">
                    <span className="text-slate-500">Packets Analyzed</span>
                    <span className="text-slate-300 font-semibold">{riskData.network.features.packet_count.toLocaleString()}</span>
                  </div>
                )}
                {riskData.network.features.avg_packet_size !== undefined && (
                  <div className="flex justify-between items-center text-xs">
                    <span className="text-slate-500">Avg Packet Size</span>
                    <span className="text-slate-300 font-semibold">{riskData.network.features.avg_packet_size.toFixed(0)} bytes</span>
                  </div>
                )}
              </div>
            )}
            {!riskData?.network?.features && (
              <div className="mt-3 text-xs text-slate-500 italic flex items-center gap-1">
                <svg className="w-3 h-3 animate-spin" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                </svg>
                Collecting packets...
              </div>
            )}
          </div>

          {/* Log Risk */}
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-xl p-6 border border-slate-700">
            <div className="flex items-center gap-2 mb-3">
              <svg className="w-5 h-5 text-purple-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
              </svg>
              <h3 className="text-lg font-semibold text-slate-200">Log Risk</h3>
            </div>
            <div className={`text-4xl font-bold ${getRiskColor(logRisk)}`}>
              {(logRisk * 100).toFixed(1)}%
            </div>
            {riskData?.logs?.signals && (
              <div className="mt-4 space-y-1">
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-500">Failed Logins</span>
                  <span className={`font-semibold ${riskData.logs.signals.failed_logins > 0 ? 'text-red-400' : 'text-green-400'}`}>
                    {riskData.logs.signals.failed_logins}
                  </span>
                </div>
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-500">Suspicious Processes</span>
                  <span className={`font-semibold ${riskData.logs.signals.suspicious_processes > 0 ? 'text-yellow-400' : 'text-green-400'}`}>
                    {riskData.logs.signals.suspicious_processes}
                  </span>
                </div>
                {riskData.logs.signals.abnormal_frequency > 0 && (
                  <div className="flex justify-between items-center text-xs">
                    <span className="text-slate-500">Abnormal Patterns</span>
                    <span className="text-orange-400 font-semibold">{riskData.logs.signals.abnormal_frequency}</span>
                  </div>
                )}
              </div>
            )}
            {!riskData?.logs?.signals && (
              <div className="mt-3 text-xs text-slate-500 italic flex items-center gap-1">
                <svg className="w-3 h-3 animate-spin" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                </svg>
                Analyzing logs...
              </div>
            )}
          </div>

          {/* Threat Risk */}
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-xl p-6 border border-slate-700">
            <div className="flex items-center gap-2 mb-3">
              <svg className="w-5 h-5 text-red-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
              </svg>
              <h3 className="text-lg font-semibold text-slate-200">Threat Intel</h3>
            </div>
            <div className={`text-4xl font-bold ${getRiskColor(threatRisk)}`}>
              {(threatRisk * 100).toFixed(1)}%
            </div>
            {riskData?.threat && riskData.threat.source && (
              <div className="mt-4 space-y-1">
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-500">Source</span>
                  <span className="text-slate-300 font-semibold font-mono text-[10px]">{riskData.threat.source}</span>
                </div>
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-500">Pulse Count</span>
                  <span className={`font-semibold ${(riskData.threat.pulse_count || 0) > 0 ? 'text-orange-400' : 'text-slate-400'}`}>
                    {riskData.threat.pulse_count || 0}
                  </span>
                </div>
                {riskData.threat.malicious_count > 0 && (
                  <div className="flex justify-between items-center text-xs">
                    <span className="text-slate-500">Malicious Indicators</span>
                    <span className="text-red-400 font-semibold">{riskData.threat.malicious_count}</span>
                  </div>
                )}
              </div>
            )}
            {!riskData?.threat?.source && (
              <div className="mt-3 text-xs text-slate-500 italic flex items-center gap-1">
                <svg className="w-3 h-3 animate-spin" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                </svg>
                Querying threat feeds...
              </div>
            )}
          </div>
        </div>

        {/* Visualization Charts */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-8">
          {/* Risk Trend Chart */}
          {riskHistory.length > 0 && (
            <div className="bg-slate-800/50 backdrop-blur-sm rounded-xl p-6 border border-slate-700">
              <h3 className="text-lg font-semibold text-slate-200 mb-4 flex items-center gap-2">
                <svg className="w-5 h-5 text-blue-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 7h8m0 0v8m0-8l-8 8-4-4-6 6" />
                </svg>
                Risk Score Trend
              </h3>
              <ResponsiveContainer width="100%" height={250}>
                <LineChart data={riskHistory}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#475569" />
                  <XAxis 
                    dataKey="time" 
                    style={{ fontSize: '12px', color: '#94a3b8' }}
                    angle={-45}
                    textAnchor="end"
                    height={80}
                  />
                  <YAxis 
                    style={{ fontSize: '12px', color: '#94a3b8' }}
                    domain={[0, 100]}
                  />
                  <Tooltip 
                    contentStyle={{ 
                      backgroundColor: '#1e293b', 
                      border: '1px solid #475569',
                      borderRadius: '8px'
                    }}
                    formatter={(value) => value.toFixed(1) + '%'}
                  />
                  <Legend style={{ color: '#94a3b8' }} />
                  <Line 
                    type="monotone" 
                    dataKey="final" 
                    stroke="#fbbf24" 
                    dot={false}
                    strokeWidth={2}
                    name="Final Risk"
                  />
                  <Line 
                    type="monotone" 
                    dataKey="network" 
                    stroke="#3b82f6" 
                    dot={false}
                    strokeWidth={1}
                    name="Network"
                    opacity={0.7}
                  />
                  <Line 
                    type="monotone" 
                    dataKey="log" 
                    stroke="#8b5cf6" 
                    dot={false}
                    strokeWidth={1}
                    name="Logs"
                    opacity={0.7}
                  />
                  <Line 
                    type="monotone" 
                    dataKey="threat" 
                    stroke="#f43f5e" 
                    dot={false}
                    strokeWidth={1}
                    name="Threat"
                    opacity={0.7}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}

          {/* Protocol Distribution Chart */}
          {getProtocolChartData().length > 0 ? (
            <div className="bg-slate-800/50 backdrop-blur-sm rounded-xl p-6 border border-slate-700">
              <h3 className="text-lg font-semibold text-slate-200 mb-4 flex items-center gap-2">
                <svg className="w-5 h-5 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
                </svg>
                Network Protocol Distribution
              </h3>
              <div className="flex flex-col lg:flex-row items-center gap-6">
                <div className="w-full lg:w-1/2">
                  <ResponsiveContainer width="100%" height={250}>
                    <PieChart>
                      <Pie
                        data={getProtocolChartData()}
                        cx="50%"
                        cy="50%"
                        labelLine={true}
                        label={({ name, percentage }) => `${name}: ${percentage}%`}
                        outerRadius={80}
                        fill="#8884d8"
                        dataKey="value"
                      >
                        {getProtocolChartData().map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.fill} />
                        ))}
                      </Pie>
                      <Tooltip 
                        contentStyle={{ 
                          backgroundColor: '#1e293b', 
                          border: '1px solid #475569',
                          borderRadius: '8px'
                        }}
                        formatter={(value) => value + '%'}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="w-full lg:w-1/2 space-y-2">
                  {getProtocolChartData().map((entry, idx) => (
                    <div key={idx} className="flex items-center justify-between bg-slate-900/50 rounded p-3">
                      <div className="flex items-center gap-2">
                        <div className="w-3 h-3 rounded-full" style={{ backgroundColor: entry.fill }}></div>
                        <span className="text-sm font-medium text-slate-300">{entry.name}</span>
                      </div>
                      <span className="text-sm font-bold" style={{ color: entry.fill }}>
                        {entry.percentage}%
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : riskData?.network?.features && (
            <div className="bg-slate-800/50 backdrop-blur-sm rounded-xl p-6 border border-slate-700">
              <h3 className="text-lg font-semibold text-slate-200 mb-4 flex items-center gap-2">
                <svg className="w-5 h-5 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
                </svg>
                Network Protocol Distribution
              </h3>
              {riskData.network.features.total_packets > 0 ? (
                <div className="space-y-2">
                  <div className="text-xs text-slate-400 mb-3">
                    Total Packets Captured: <span className="font-semibold text-slate-200">{riskData.network.features.total_packets}</span>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    {Object.entries(riskData.network.features.protocol_distribution || {})
                      .sort((a, b) => b[1] - a[1])
                      .map(([protocol, percentage], idx) => (
                        <div key={idx} className="bg-slate-900/50 rounded p-3">
                          <div className="text-xs text-slate-400 uppercase">{protocol}</div>
                          <div className="text-lg font-bold text-blue-400">{(percentage * 100).toFixed(1)}%</div>
                          <div className="w-full bg-slate-700 rounded-full h-1 mt-2">
                            <div 
                              className="bg-blue-500 h-1 rounded-full" 
                              style={{width: `${percentage * 100}%`}}
                            ></div>
                          </div>
                        </div>
                      ))}
                  </div>
                </div>
              ) : (
                <div className="text-center py-8 text-slate-400">
                  <svg className="w-12 h-12 mx-auto mb-2 opacity-50 animate-pulse" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 10V3L4 14h7v7l9-11h-7z" />
                  </svg>
                  Capturing network packets...
                </div>
              )}
            </div>
          )}
        </div>

        {/* Risk Component Bar Chart */}
        {getRiskComponentData().length > 0 && (
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-xl p-6 border border-slate-700 mb-8">
            <h3 className="text-lg font-semibold text-slate-200 mb-4 flex items-center gap-2">
              <svg className="w-5 h-5 text-orange-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
              </svg>
              Risk Component Breakdown
            </h3>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={getRiskComponentData()}>
                <CartesianGrid strokeDasharray="3 3" stroke="#475569" />
                <XAxis dataKey="name" style={{ fontSize: '12px', color: '#94a3b8' }} />
                <YAxis style={{ fontSize: '12px', color: '#94a3b8' }} domain={[0, 100]} />
                <Tooltip 
                  contentStyle={{ 
                    backgroundColor: '#1e293b', 
                    border: '1px solid #475569',
                    borderRadius: '8px'
                  }}
                  formatter={(value) => value.toFixed(1) + '%'}
                />
                <Bar dataKey="risk" name="Risk Score (%)" radius={[8, 8, 0, 0]}>
                  {getRiskComponentData().map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}

        {/* SHAP Explanation */}
        {riskData?.explanation?.top_features && riskData.explanation.top_features.length > 0 && (
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-xl p-6 border border-slate-700 mb-8">
            <h3 className="text-lg font-semibold text-slate-200 mb-4 flex items-center gap-2">
              <svg className="w-5 h-5 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
              </svg>
              Top Risk Contributing Features (SHAP Analysis)
            </h3>
            <p className="text-xs text-slate-400 mb-4">Features with the highest impact on the network risk prediction</p>
            <div className="space-y-2">
              {riskData.explanation.top_features.slice(0, 10).map((feature, idx) => {
                const maxImpact = Math.max(...riskData.explanation.top_features.map(f => Math.abs(f.impact_value)))
                const barWidth = (Math.abs(feature.impact_value) / maxImpact) * 100
                const isPositive = feature.impact_value >= 0
                
                return (
                  <div key={idx} className="bg-slate-900/50 rounded-lg p-3 hover:bg-slate-900/70 transition">
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-sm text-slate-300 font-mono truncate flex-1">{feature.feature_name}</span>
                      <span className={`text-sm font-bold ml-2 ${isPositive ? 'text-red-400' : 'text-green-400'} tabular-nums`}>
                        {isPositive ? '+' : ''}{feature.impact_value.toFixed(4)}
                      </span>
                    </div>
                    <div className="relative h-2 bg-slate-800 rounded-full overflow-hidden">
                      <div 
                        className={`absolute h-full ${isPositive ? 'bg-red-500' : 'bg-green-500'} transition-all duration-500 rounded-full`}
                        style={{ width: `${barWidth}%` }}
                      />
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        )}

        {/* Recent Alerts */}
        <div className="bg-slate-800/50 backdrop-blur-sm rounded-xl p-6 border border-slate-700 mb-8">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-lg font-semibold text-slate-200 flex items-center gap-2">
              <svg className="w-5 h-5 text-orange-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9" />
              </svg>
              Recent Alerts
            </h3>
            {alerts.length > 0 && (
              <span className="text-xs text-slate-400 bg-slate-900/50 px-2 py-1 rounded-full">
                {alerts.length} total
              </span>
            )}
          </div>
          <div className="space-y-3 max-h-96 overflow-y-auto custom-scrollbar">
            {alerts.length === 0 ? (
              <div className="text-center py-8 text-slate-400">
                <svg className="w-12 h-12 mx-auto mb-2 opacity-50" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                <p className="font-medium">No alerts recorded</p>
                <p className="text-xs mt-1">System is monitoring normally</p>
              </div>
            ) : (
              alerts.map((alert) => (
                <div key={alert.id} className="bg-slate-900/50 rounded-lg p-4 border border-slate-700 hover:border-slate-600 hover:shadow-lg transition-all">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
                    <div className={`inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold ${getRiskStatusColor(alert.final_risk)} text-white w-fit`}>
                      <svg className="w-3 h-3" fill="currentColor" viewBox="0 0 20 20">
                        <path fillRule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7 4a1 1 0 11-2 0 1 1 0 012 0zm-1-9a1 1 0 00-1 1v4a1 1 0 102 0V6a1 1 0 00-1-1z" clipRule="evenodd" />
                      </svg>
                      {(alert.final_risk * 100).toFixed(1)}% Risk
                    </div>
                    <span className="text-xs text-slate-500 flex items-center gap-1">
                      <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
                      </svg>
                      {new Date(alert.timestamp).toLocaleString()}
                    </span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs mb-2">
                    <div className="flex items-center gap-1 text-slate-400">
                      <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9" />
                      </svg>
                      <span className="text-slate-300 font-mono text-[11px]">{alert.source_ip}</span>
                    </div>
                    <div className="flex items-center gap-1 text-slate-400">
                      <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M7 7h.01M7 3h5c.512 0 1.024.195 1.414.586l7 7a2 2 0 010 2.828l-7 7a2 2 0 01-2.828 0l-7-7A1.994 1.994 0 013 12V7a4 4 0 014-4z" />
                      </svg>
                      <span className="text-slate-300">ID #{alert.id}</span>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2 text-xs">
                    <div className="bg-blue-500/10 px-2 py-1 rounded flex items-center gap-1">
                      <span className="text-slate-500">Network:</span>
                      <span className={`font-semibold ${getRiskColor(alert.network_risk)}`}>
                        {(alert.network_risk * 100).toFixed(1)}%
                      </span>
                    </div>
                    <div className="bg-purple-500/10 px-2 py-1 rounded flex items-center gap-1">
                      <span className="text-slate-500">Log:</span>
                      <span className={`font-semibold ${getRiskColor(alert.log_risk)}`}>
                        {(alert.log_risk * 100).toFixed(1)}%
                      </span>
                    </div>
                    <div className="bg-red-500/10 px-2 py-1 rounded flex items-center gap-1">
                      <span className="text-slate-500">Threat:</span>
                      <span className={`font-semibold ${getRiskColor(alert.threat_risk)}`}>
                        {(alert.threat_risk * 100).toFixed(1)}%
                      </span>
                    </div>
                  </div>
                  {alert.explanation && (
                    <div className="mt-3 pt-3 border-t border-slate-700 text-xs text-slate-400 italic">
                      {alert.explanation}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Errors Display - Filter out non-critical log privilege warnings */}
        {riskData?.errors && riskData.errors.filter(err => 
          !err.includes('OpenEventLogW') && 
          !err.includes('privilege is not held')
        ).length > 0 && (
          <div className="mt-6 bg-yellow-500/10 border border-yellow-500/30 rounded-lg p-4">
            <h4 className="text-sm font-semibold text-yellow-400 mb-2">Component Warnings:</h4>
            <ul className="text-xs text-slate-400 space-y-1">
              {riskData.errors
                .filter(err => !err.includes('OpenEventLogW') && !err.includes('privilege is not held'))
                .slice(-5)
                .map((err, idx) => (
                  <li key={idx}>• {err}</li>
                ))}
            </ul>
          </div>
        )}
        
        {/* Info box for degraded mode */}
        {showLimitedModeBanner && (
          <div className="mt-6 bg-blue-500/10 border border-blue-500/30 rounded-lg p-4">
            <div className="flex items-start gap-2">
              <svg className="w-5 h-5 text-blue-400 mt-0.5 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              <div>
                <h4 className="text-sm font-semibold text-blue-400 mb-1">Running in Limited Mode</h4>
                <p className="text-xs text-slate-400">
                  {logMonitorStatus?.message || 'Windows Security log access is limited.'} Active channel: {logMonitorStatus?.active_log_type || 'none'}.
                </p>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
    </div>
  )
}

export default App
