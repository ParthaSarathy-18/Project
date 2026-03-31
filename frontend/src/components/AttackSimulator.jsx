import { useEffect, useState } from 'react'
import axios from 'axios'

const API_BASE_URL = 'http://127.0.0.1:8000/api/v1'

const intensityOptions = [
  { id: 'low', name: 'Low' },
  { id: 'medium', name: 'Medium' },
  { id: 'high', name: 'High' },
]

const attackTypes = [
  { id: 'connection_burst', name: 'Connection Burst', description: 'Bursty TCP attempts with clear failure spikes' },
  { id: 'syn_burst', name: 'SYN-like Burst', description: 'Rapid short-timeout TCP attempts' },
  { id: 'udp_burst', name: 'UDP Burst', description: 'Controlled local UDP burst traffic' },
  { id: 'http_burst', name: 'HTTP Burst', description: 'Short web request storms with path variation' },
  { id: 'slow_connection', name: 'Slow Connection', description: 'Long-lived partial HTTP connections' },
  { id: 'port_sweep', name: 'Port Sweep', description: 'Broad sequential local port probing' },
  { id: 'auth_failure_burst', name: 'Auth Failure Burst', description: 'Repeated auth-service probe attempts' },
  { id: 'dns_query_burst', name: 'DNS Query Burst', description: 'High-rate synthetic DNS query traffic' },
]

function AttackSimulator() {
  const [attackType, setAttackType] = useState('connection_burst')
  const [targetIp, setTargetIp] = useState('127.0.0.1')
  const [duration, setDuration] = useState(20)
  const [intensity, setIntensity] = useState('high')
  const [dryRun, setDryRun] = useState(false)
  const [seed, setSeed] = useState('2026')
  const [loading, setLoading] = useState(false)
  const [notification, setNotification] = useState(null)
  const [attackHistory, setAttackHistory] = useState([])
  const [simulatorStatus, setSimulatorStatus] = useState({ active_runs: [], recent_completed_runs: [] })

  const predefinedTargets = [
    { label: 'Localhost', value: '127.0.0.1' },
    { label: 'Private A', value: '10.0.0.1' },
    { label: 'Private C', value: '192.168.1.1' },
  ]

  const showNotification = (message, type = 'success') => {
    setNotification({ message, type })
    setTimeout(() => setNotification(null), 5000)
  }

  const validateIpAddress = (ip) => {
    const parts = ip.split('.')
    if (parts.length !== 4) return false

    const octets = parts.map((part) => parseInt(part, 10))
    if (octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false

    if (octets[0] === 127) return true
    if (octets[0] === 10) return true
    if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true
    if (octets[0] === 192 && octets[1] === 168) return true

    return false
  }

  const fetchSimulatorStatus = async () => {
    try {
      const response = await axios.get(`${API_BASE_URL}/attack/status`)
      setSimulatorStatus(response.data)
    } catch (error) {
      console.error('Failed to fetch simulator status:', error)
    }
  }

  useEffect(() => {
    fetchSimulatorStatus()
    const timer = setInterval(fetchSimulatorStatus, 2000)
    return () => clearInterval(timer)
  }, [])

  const startAttack = async () => {
    if (!validateIpAddress(targetIp)) {
      showNotification('Target must be localhost or RFC1918 private IPv4 only', 'error')
      return
    }

    setLoading(true)

    try {
      const response = await axios.post(`${API_BASE_URL}/attack/start`, {
        attack_type: attackType,
        target_ip: targetIp,
        duration,
        intensity,
        dry_run: dryRun,
        seed: seed.trim() ? Number(seed) : null,
      })

      const attackRecord = {
        id: Date.now(),
        attack_id: response.data.attack_id,
        type: response.data.type,
        target: targetIp,
        duration: response.data.duration,
        intensity,
        dry_run: dryRun,
        timestamp: new Date().toLocaleString(),
        status: response.data.status,
      }

      setAttackHistory((prev) => [attackRecord, ...prev].slice(0, 12))
      showNotification(`${response.data.type} simulation started`, 'success')
      fetchSimulatorStatus()
    } catch (error) {
      const errorMsg = error.response?.data?.detail || error.message || 'Failed to start simulation'
      showNotification(errorMsg, 'error')
    } finally {
      setLoading(false)
    }
  }

  const stopAttack = async (attackId) => {
    try {
      await axios.post(`${API_BASE_URL}/attack/stop/${attackId}`)
      showNotification(`Stop requested for ${attackId}`, 'success')
      fetchSimulatorStatus()
    } catch (error) {
      const errorMsg = error.response?.data?.detail || error.message || 'Failed to stop simulation'
      showNotification(errorMsg, 'error')
    }
  }

  return (
    <div className="min-h-screen bg-slate-900 text-white p-6">
      <div className="max-w-6xl mx-auto">
        <div className="mb-8">
          <h1 className="text-4xl font-bold mb-4 bg-gradient-to-r from-red-400 to-orange-500 bg-clip-text text-transparent">
            Lab-Only Defensive Traffic Simulator
          </h1>
          <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4">
            <h3 className="text-red-300 font-semibold mb-2">LAB-ONLY WARNING</h3>
            <p className="text-slate-300 text-sm leading-relaxed">
              This simulator is restricted to localhost and RFC1918 private targets for defensive validation only.
              Public IPs and external networks are blocked by policy.
            </p>
          </div>
        </div>

        {notification && (
          <div className={`fixed top-6 right-6 z-50 max-w-md ${
            notification.type === 'success' ? 'bg-green-500/20 border-green-500' : 'bg-red-500/20 border-red-500'
          } border rounded-lg p-4 shadow-lg backdrop-blur-sm`}>
            <p className={`text-sm ${notification.type === 'success' ? 'text-green-100' : 'text-red-100'}`}>
              {notification.message}
            </p>
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 space-y-6">
            <div className="bg-slate-800 rounded-xl p-6 border border-slate-700">
              <h2 className="text-xl font-semibold mb-4">Simulation Profile</h2>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {attackTypes.map((attack) => (
                  <button
                    key={attack.id}
                    onClick={() => setAttackType(attack.id)}
                    className={`p-4 rounded-lg border text-left transition-all ${
                      attackType === attack.id
                        ? 'border-blue-500 bg-blue-500/20'
                        : 'border-slate-600 bg-slate-700/40 hover:border-slate-500'
                    }`}
                  >
                    <div className="font-semibold text-sm">{attack.name}</div>
                    <div className="text-xs text-slate-400 mt-1">{attack.description}</div>
                  </button>
                ))}
              </div>
            </div>

            <div className="bg-slate-800 rounded-xl p-6 border border-slate-700 space-y-4">
              <h2 className="text-xl font-semibold">Run Controls</h2>

              <div>
                <label className="block text-sm font-medium text-slate-300 mb-2">Target IP (localhost/private only)</label>
                <div className="flex flex-wrap gap-2 mb-2">
                  {predefinedTargets.map((target) => (
                    <button
                      key={target.value}
                      onClick={() => setTargetIp(target.value)}
                      className="px-3 py-1.5 bg-slate-700 hover:bg-slate-600 rounded-lg text-sm transition"
                    >
                      {target.label}
                    </button>
                  ))}
                </div>
                <input
                  type="text"
                  value={targetIp}
                  onChange={(e) => setTargetIp(e.target.value)}
                  className="w-full px-4 py-3 bg-slate-700 border border-slate-600 rounded-lg focus:outline-none focus:border-blue-500"
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-2">Duration: {duration}s</label>
                  <input
                    type="range"
                    min="5"
                    max="60"
                    value={duration}
                    onChange={(e) => setDuration(parseInt(e.target.value, 10))}
                    className="w-full h-2 bg-slate-600 rounded-lg appearance-none cursor-pointer accent-blue-500"
                  />
                </div>

                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-2">Intensity</label>
                  <select
                    value={intensity}
                    onChange={(e) => setIntensity(e.target.value)}
                    className="w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-lg"
                  >
                    {intensityOptions.map((item) => (
                      <option key={item.id} value={item.id}>{item.name}</option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-2">Seed (optional)</label>
                  <input
                    type="number"
                    value={seed}
                    onChange={(e) => setSeed(e.target.value)}
                    className="w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-lg"
                  />
                </div>
              </div>

              <label className="flex items-center gap-2 text-sm text-slate-300">
                <input
                  type="checkbox"
                  checked={dryRun}
                  onChange={(e) => setDryRun(e.target.checked)}
                  className="accent-blue-500"
                />
                Dry-run mode (metadata progression only, no network traffic)
              </label>

              <button
                onClick={startAttack}
                disabled={loading}
                className={`w-full py-3 rounded-xl font-bold transition-all ${
                  loading
                    ? 'bg-slate-600 cursor-not-allowed'
                    : 'bg-gradient-to-r from-red-500 to-orange-500 hover:from-red-600 hover:to-orange-600'
                }`}
              >
                {loading ? 'Starting...' : 'Start Simulation'}
              </button>
            </div>

            <div className="bg-slate-800 rounded-xl p-6 border border-slate-700">
              <h2 className="text-xl font-semibold mb-4">Recent Launches</h2>
              {attackHistory.length === 0 ? (
                <p className="text-slate-400 text-sm">No simulation runs started yet.</p>
              ) : (
                <div className="space-y-2 max-h-64 overflow-y-auto">
                  {attackHistory.map((item) => (
                    <div key={item.id} className="bg-slate-700/50 border border-slate-600 rounded-lg p-3 text-xs">
                      <div className="flex justify-between">
                        <span className="font-semibold">{item.type}</span>
                        <span className="text-slate-400">{item.timestamp}</span>
                      </div>
                      <div className="text-slate-300 mt-1">
                        target={item.target} duration={item.duration}s intensity={item.intensity} dry_run={String(item.dry_run)}
                      </div>
                      <div className="text-slate-500 mt-1">attack_id={item.attack_id}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="lg:col-span-1 space-y-6">
            <div className="bg-slate-800 rounded-xl p-6 border border-slate-700 sticky top-6">
              <h2 className="text-xl font-semibold mb-4">Live Simulator Status</h2>

              <div className="mb-3 text-xs text-red-300 bg-red-500/10 border border-red-500/30 rounded p-2">
                {simulatorStatus?.safety_notice || 'Lab-only simulation mode'}
              </div>

              {simulatorStatus?.active_runs?.length > 0 ? (
                <div className="space-y-3">
                  {simulatorStatus.active_runs.map((run) => (
                    <div key={run.attack_id} className="bg-slate-700/50 border border-slate-600 rounded-lg p-3 text-xs space-y-1">
                      <div className="font-semibold text-slate-100">{run.scenario_name}</div>
                      <div className="text-slate-300">stage={run.current_stage} remaining={run.remaining_seconds}s</div>
                      <div className="text-slate-400">target={run.target} intensity={run.intensity}</div>
                      <div className="text-slate-400">connections={run.metrics.connection_attempts} failures={run.metrics.connection_failures}</div>
                      <button
                        onClick={() => stopAttack(run.attack_id)}
                        className="mt-1 px-2 py-1 bg-red-500/80 hover:bg-red-500 text-white rounded"
                      >
                        Stop
                      </button>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-slate-400 text-sm">No active simulations.</p>
              )}

              <div className="mt-6">
                <h3 className="font-semibold text-sm mb-2">Recent Completed Runs</h3>
                {simulatorStatus?.recent_completed_runs?.length > 0 ? (
                  <div className="space-y-2 max-h-64 overflow-y-auto">
                    {simulatorStatus.recent_completed_runs.slice().reverse().map((run) => (
                      <div key={run.attack_id} className="bg-slate-700/40 border border-slate-600 rounded-lg p-2 text-xs">
                        <div className="font-semibold">{run.scenario_name}</div>
                        <div className="text-slate-400">status={run.status} runtime={run.runtime_seconds}s</div>
                        <div className="text-slate-400">avg_latency={run.metrics?.avg_latency_ms || 0}ms</div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-slate-500 text-xs">No completed runs yet.</p>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

export default AttackSimulator
