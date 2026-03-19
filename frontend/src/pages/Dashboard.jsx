import { useState, useEffect, useCallback } from 'react';
import { useOutletContext, useNavigate } from 'react-router-dom';
import { 
  Shield, 
  Usb, 
  AlertTriangle, 
  Activity,
  TrendingUp,
  TrendingDown,
  Clock,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  Check,
  X,
  Eye
} from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { Skeleton } from '@/components/ui/skeleton';
import { 
  LineChart, 
  Line, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer,
  AreaChart,
  Area
} from 'recharts';
import { analyticsAPI, deviceAPI, threatAPI } from '@/services/api';
import { toast } from 'sonner';

// Risk gauge component
const RiskGauge = ({ score, level }) => {
  const circumference = 2 * Math.PI * 45;
  const strokeDashoffset = circumference - (score / 100) * circumference;
  
  const getColor = () => {
    if (score <= 20) return '#10b981';
    if (score <= 50) return '#f59e0b';
    if (score <= 80) return '#f97316';
    return '#ef4444';
  };

  return (
    <div className="risk-gauge relative">
      <svg className="risk-gauge-ring w-full h-full" viewBox="0 0 100 100">
        <circle
          className="risk-gauge-bg"
          cx="50"
          cy="50"
          r="45"
        />
        <circle
          className="risk-gauge-progress"
          cx="50"
          cy="50"
          r="45"
          stroke={getColor()}
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
        />
      </svg>
      <div className="risk-gauge-text">
        <span className="text-2xl font-bold text-white" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
          {score}%
        </span>
        <span className={`text-xs font-medium ${
          level === 'LOW' ? 'text-emerald-400' :
          level === 'MEDIUM' ? 'text-amber-400' :
          level === 'HIGH' ? 'text-orange-400' : 'text-red-400'
        }`}>
          {level}
        </span>
      </div>
    </div>
  );
};

// Stat card component
const StatCard = ({ title, value, icon: Icon, trend, color = 'blue', loading }) => {
  if (loading) {
    return (
      <Card className="glass-card stat-card">
        <CardContent className="p-5">
          <Skeleton className="h-4 w-24 mb-3" />
          <Skeleton className="h-8 w-16 mb-2" />
          <Skeleton className="h-3 w-20" />
        </CardContent>
      </Card>
    );
  }

  const colorClasses = {
    blue: 'from-blue-500/20 to-blue-600/10 border-blue-500/30',
    emerald: 'from-emerald-500/20 to-emerald-600/10 border-emerald-500/30',
    amber: 'from-amber-500/20 to-amber-600/10 border-amber-500/30',
    red: 'from-red-500/20 to-red-600/10 border-red-500/30',
  };

  const iconColors = {
    blue: 'text-blue-400',
    emerald: 'text-emerald-400',
    amber: 'text-amber-400',
    red: 'text-red-400',
  };

  return (
    <Card className="glass-card stat-card">
      <CardContent className="p-5">
        <div className="flex items-center justify-between mb-3">
          <span className="text-sm text-slate-400">{title}</span>
          <div className={`w-9 h-9 rounded-lg bg-gradient-to-br ${colorClasses[color]} border flex items-center justify-center`}>
            <Icon className={`w-5 h-5 ${iconColors[color]}`} />
          </div>
        </div>
        <div className="flex items-end gap-2">
          <span className="text-3xl font-bold text-white" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
            {value}
          </span>
          {trend !== undefined && (
            <span className={`text-xs flex items-center gap-1 mb-1 ${trend >= 0 ? 'text-red-400' : 'text-emerald-400'}`}>
              {trend >= 0 ? <TrendingUp className="w-3 h-3" /> : <TrendingDown className="w-3 h-3" />}
              {Math.abs(trend)}%
            </span>
          )}
        </div>
      </CardContent>
    </Card>
  );
};

// Severity badge component
const SeverityBadge = ({ severity }) => {
  const classes = {
    LOW: 'risk-low',
    MEDIUM: 'risk-medium',
    HIGH: 'risk-high',
    CRITICAL: 'risk-critical',
  };

  return (
    <Badge variant="outline" className={`${classes[severity]} border px-2 py-0.5`}>
      {severity}
    </Badge>
  );
};

// Trust level badge
const TrustBadge = ({ level }) => {
  const config = {
    TRUSTED: { icon: ShieldCheck, color: 'text-emerald-400 bg-emerald-500/10' },
    UNKNOWN: { icon: Shield, color: 'text-slate-400 bg-slate-500/10' },
    SUSPICIOUS: { icon: ShieldAlert, color: 'text-amber-400 bg-amber-500/10' },
    BLOCKED: { icon: ShieldX, color: 'text-red-400 bg-red-500/10' },
  };

  const { icon: Icon, color } = config[level] || config.UNKNOWN;

  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-1 rounded-md text-xs font-medium ${color}`}>
      <Icon className="w-3.5 h-3.5" />
      {level}
    </span>
  );
};

export const Dashboard = () => {
  const { refreshTrigger, onRefresh } = useOutletContext();
  const navigate = useNavigate();
  
  const [loading, setLoading] = useState(true);
  const [dashboardData, setDashboardData] = useState(null);
  const [riskTrend, setRiskTrend] = useState([]);
  const [recentThreats, setRecentThreats] = useState([]);
  const [activeDevices, setActiveDevices] = useState([]);

  const fetchDashboardData = useCallback(async () => {
    try {
      const [dashRes, trendRes, threatsRes, devicesRes] = await Promise.all([
        analyticsAPI.getDashboard(),
        analyticsAPI.getRiskTrend(1), // Last 24 hours
        threatAPI.getRecent(5),
        deviceAPI.getAll({ status: 'ACTIVE', limit: 5 }),
      ]);

      setDashboardData(dashRes.data);
      
      // Format trend data for chart
      const trendData = trendRes.data.trend.map((item, index) => ({
        time: new Date(item.timestamp).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }),
        risk: item.risk_score,
      }));
      // Sample every nth point to avoid overcrowding
      const sampledData = trendData.filter((_, i) => i % 3 === 0);
      setRiskTrend(sampledData);
      
      setRecentThreats(threatsRes.data.threats || []);
      setActiveDevices(devicesRes.data.devices || []);
    } catch (error) {
      console.error('Failed to fetch dashboard data:', error);
      toast.error('Failed to load dashboard');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDashboardData();
  }, [fetchDashboardData, refreshTrigger]);

  const handleDeviceAction = async (deviceId, action) => {
    try {
      if (action === 'approve') {
        await deviceAPI.approve(deviceId);
        toast.success('Device Approved');
      } else if (action === 'block') {
        await deviceAPI.block(deviceId);
        toast.success('Device Blocked');
      } else if (action === 'monitor') {
        await deviceAPI.monitor(deviceId);
        toast.success('Device set to Monitor Mode');
      }
      onRefresh?.();
    } catch (error) {
      toast.error('Action Failed', { description: error.message });
    }
  };

  const CustomTooltip = ({ active, payload, label }) => {
    if (active && payload && payload.length) {
      return (
        <div className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 shadow-lg">
          <p className="text-xs text-slate-400">{label}</p>
          <p className="text-sm font-medium text-white">
            Risk: <span className={`${
              payload[0].value <= 20 ? 'text-emerald-400' :
              payload[0].value <= 50 ? 'text-amber-400' :
              payload[0].value <= 80 ? 'text-orange-400' : 'text-red-400'
            }`}>{payload[0].value}%</span>
          </p>
        </div>
      );
    }
    return null;
  };

  return (
    <div className="space-y-6 animate-fade-in" data-testid="dashboard-page">
      {/* Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Connected Devices"
          value={dashboardData?.active_devices || 0}
          icon={Usb}
          color="blue"
          loading={loading}
        />
        <StatCard
          title="Active Threats"
          value={dashboardData?.active_threats || 0}
          icon={AlertTriangle}
          color="red"
          loading={loading}
        />
        <StatCard
          title="24h Threats"
          value={dashboardData?.recent_threats_24h || 0}
          icon={Activity}
          color="amber"
          loading={loading}
        />
        <StatCard
          title="Blocked Devices"
          value={dashboardData?.blocked_devices || 0}
          icon={ShieldX}
          color="emerald"
          loading={loading}
        />
      </div>

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Risk Trend Chart */}
        <Card className="glass-card lg:col-span-8">
          <CardHeader className="pb-2">
            <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
              Risk Trend (Last 24 Hours)
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="h-64">
              {loading ? (
                <Skeleton className="w-full h-full" />
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={riskTrend}>
                    <defs>
                      <linearGradient id="riskGradient" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3}/>
                        <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.1)" />
                    <XAxis 
                      dataKey="time" 
                      stroke="#64748b" 
                      fontSize={11}
                      tickLine={false}
                      axisLine={false}
                    />
                    <YAxis 
                      stroke="#64748b" 
                      fontSize={11}
                      tickLine={false}
                      axisLine={false}
                      domain={[0, 100]}
                    />
                    <Tooltip content={<CustomTooltip />} />
                    <Area
                      type="monotone"
                      dataKey="risk"
                      stroke="#3b82f6"
                      strokeWidth={2}
                      fill="url(#riskGradient)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Risk Gauge */}
        <Card className="glass-card lg:col-span-4">
          <CardHeader className="pb-2">
            <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
              Current Risk Level
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col items-center justify-center py-4">
            {loading ? (
              <Skeleton className="w-32 h-32 rounded-full" />
            ) : (
              <>
                <RiskGauge 
                  score={Math.round(dashboardData?.average_risk || 0)} 
                  level={dashboardData?.risk_level || 'LOW'} 
                />
                <div className="mt-4 text-center">
                  <p className="text-sm text-slate-400">
                    Based on {dashboardData?.active_devices || 0} active device(s)
                  </p>
                  <p className="text-xs text-slate-500 mt-1">
                    {dashboardData?.active_threats || 0} unresolved threat(s)
                  </p>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Recent Threats & Connected Devices */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Recent Threats */}
        <Card className="glass-card">
          <CardHeader className="pb-2 flex flex-row items-center justify-between">
            <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
              Recent Threats
            </CardTitle>
            <Button 
              variant="ghost" 
              size="sm" 
              onClick={() => navigate('/threats')}
              className="text-blue-400 hover:text-blue-300"
              data-testid="view-all-threats-btn"
            >
              View All
            </Button>
          </CardHeader>
          <CardContent className="space-y-2">
            {loading ? (
              [...Array(3)].map((_, i) => (
                <Skeleton key={i} className="h-16 w-full" />
              ))
            ) : recentThreats.length === 0 ? (
              <div className="text-center py-8 text-slate-500">
                <ShieldCheck className="w-12 h-12 mx-auto mb-2 opacity-50" />
                <p>No recent threats detected</p>
              </div>
            ) : (
              recentThreats.map((threat, index) => (
                <div 
                  key={threat.threat_id} 
                  className={`threat-item animate-slide-in stagger-${index + 1}`}
                  data-testid={`threat-item-${threat.threat_id}`}
                >
                  <div className={`w-2 h-12 rounded-full ${
                    threat.severity === 'CRITICAL' ? 'bg-red-500 pulse-critical' :
                    threat.severity === 'HIGH' ? 'bg-orange-500' :
                    threat.severity === 'MEDIUM' ? 'bg-amber-500' : 'bg-emerald-500'
                  }`} />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={threat.severity} />
                      <span className="text-sm font-medium text-slate-200 truncate">
                        {threat.threat_name}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500 mt-1 truncate">
                      {threat.file_name || 'No file associated'} · {threat.detection_method}
                    </p>
                  </div>
                  <div className="text-right">
                    <span className="text-lg font-bold text-white" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                      {threat.risk_score}
                    </span>
                    <p className="text-xs text-slate-500 flex items-center gap-1 justify-end">
                      <Clock className="w-3 h-3" />
                      {new Date(threat.timestamp).toLocaleTimeString()}
                    </p>
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        {/* Connected Devices */}
        <Card className="glass-card">
          <CardHeader className="pb-2 flex flex-row items-center justify-between">
            <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
              Connected Devices
            </CardTitle>
            <Button 
              variant="ghost" 
              size="sm" 
              onClick={() => navigate('/devices')}
              className="text-blue-400 hover:text-blue-300"
              data-testid="view-all-devices-btn"
            >
              View All
            </Button>
          </CardHeader>
          <CardContent className="space-y-2">
            {loading ? (
              [...Array(3)].map((_, i) => (
                <Skeleton key={i} className="h-16 w-full" />
              ))
            ) : activeDevices.length === 0 ? (
              <div className="text-center py-8 text-slate-500">
                <Usb className="w-12 h-12 mx-auto mb-2 opacity-50" />
                <p>No devices connected</p>
              </div>
            ) : (
              activeDevices.map((device, index) => (
                <div 
                  key={device.device_id} 
                  className={`device-card animate-slide-in stagger-${index + 1}`}
                  data-testid={`device-item-${device.device_id}`}
                >
                  <div className="flex items-center gap-3">
                    <div className="device-icon">
                      <Usb className="w-5 h-5 text-blue-400" />
                    </div>
                    <div>
                      <p className="text-sm font-medium text-slate-200">
                        {device.vendor} {device.product}
                      </p>
                      <div className="flex items-center gap-2 mt-1">
                        <TrustBadge level={device.trust_level} />
                        <span className="text-xs text-slate-500">{device.device_type}</span>
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className="text-right mr-3">
                      <div className="flex items-center gap-1">
                        <span className="text-sm font-medium text-slate-300">
                          {device.average_risk}%
                        </span>
                        <span className={`text-xs ${
                          device.average_risk <= 20 ? 'text-emerald-400' :
                          device.average_risk <= 50 ? 'text-amber-400' :
                          device.average_risk <= 80 ? 'text-orange-400' : 'text-red-400'
                        }`}>
                          Risk
                        </span>
                      </div>
                    </div>
                    <div className="flex gap-1">
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-8 w-8 text-emerald-400 hover:text-emerald-300 hover:bg-emerald-500/10"
                        onClick={() => handleDeviceAction(device.device_id, 'approve')}
                        title="Approve"
                        data-testid={`approve-device-${device.device_id}`}
                      >
                        <Check className="w-4 h-4" />
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-8 w-8 text-red-400 hover:text-red-300 hover:bg-red-500/10"
                        onClick={() => handleDeviceAction(device.device_id, 'block')}
                        title="Block"
                        data-testid={`block-device-${device.device_id}`}
                      >
                        <X className="w-4 h-4" />
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-8 w-8 text-amber-400 hover:text-amber-300 hover:bg-amber-500/10"
                        onClick={() => handleDeviceAction(device.device_id, 'monitor')}
                        title="Monitor"
                        data-testid={`monitor-device-${device.device_id}`}
                      >
                        <Eye className="w-4 h-4" />
                      </Button>
                    </div>
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
};

export default Dashboard;
