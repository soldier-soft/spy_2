import { useState, useEffect, useCallback } from 'react';
import { useOutletContext } from 'react-router-dom';
import { 
  BarChart3, 
  Download,
  Calendar,
  TrendingUp,
  PieChart,
  Activity,
  Shield,
  AlertTriangle,
  RefreshCw
} from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Calendar as CalendarComponent } from '@/components/ui/calendar';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import {
  LineChart,
  Line,
  AreaChart,
  Area,
  BarChart,
  Bar,
  PieChart as RechartsPie,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend
} from 'recharts';
import { analyticsAPI } from '@/services/api';
import { toast } from 'sonner';
import { format } from 'date-fns';

const COLORS = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6'];

export const Analytics = () => {
  const { refreshTrigger } = useOutletContext();
  
  const [loading, setLoading] = useState(true);
  const [period, setPeriod] = useState('7');
  const [dateRange, setDateRange] = useState({ from: null, to: null });
  
  const [riskTrend, setRiskTrend] = useState([]);
  const [threatDistribution, setThreatDistribution] = useState([]);
  const [topDevices, setTopDevices] = useState([]);
  const [dashboardStats, setDashboardStats] = useState(null);

  const fetchAnalytics = useCallback(async () => {
    try {
      setLoading(true);
      const days = parseInt(period);
      
      const [trendRes, distributionRes, devicesRes, dashRes] = await Promise.all([
        analyticsAPI.getRiskTrend(days),
        analyticsAPI.getThreatTypes(),
        analyticsAPI.getTopDevices(5),
        analyticsAPI.getDashboard(),
      ]);

      // Process risk trend data - aggregate by day
      const trendData = trendRes.data.trend || [];
      const aggregatedTrend = [];
      const dailyData = {};
      
      trendData.forEach(item => {
        const date = new Date(item.timestamp).toLocaleDateString();
        if (!dailyData[date]) {
          dailyData[date] = { scores: [], count: 0 };
        }
        dailyData[date].scores.push(item.risk_score);
        dailyData[date].count++;
      });

      Object.entries(dailyData).forEach(([date, data]) => {
        const avgScore = Math.round(data.scores.reduce((a, b) => a + b, 0) / data.scores.length);
        const maxScore = Math.max(...data.scores);
        const minScore = Math.min(...data.scores);
        aggregatedTrend.push({
          date,
          avg: avgScore,
          max: maxScore,
          min: minScore,
        });
      });

      setRiskTrend(aggregatedTrend.slice(-days));
      setThreatDistribution(distributionRes.data.distribution || []);
      setTopDevices(devicesRes.data.devices || []);
      setDashboardStats(dashRes.data);
    } catch (error) {
      console.error('Failed to fetch analytics:', error);
      toast.error('Failed to load analytics');
    } finally {
      setLoading(false);
    }
  }, [period]);

  useEffect(() => {
    fetchAnalytics();
  }, [fetchAnalytics, refreshTrigger]);

  const handleExport = async (format) => {
    try {
      const response = await analyticsAPI.exportData(format);
      
      if (format === 'csv') {
        const blob = new Blob([response.data], { type: 'text/csv' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `spyusb_threats_${new Date().toISOString().split('T')[0]}.csv`;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
      } else {
        const dataStr = JSON.stringify(response.data.data, null, 2);
        const blob = new Blob([dataStr], { type: 'application/json' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `spyusb_threats_${new Date().toISOString().split('T')[0]}.json`;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
      }
      
      toast.success('Export successful');
    } catch (error) {
      toast.error('Export failed');
    }
  };

  const CustomTooltip = ({ active, payload, label }) => {
    if (active && payload && payload.length) {
      return (
        <div className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 shadow-lg">
          <p className="text-xs text-slate-400 mb-1">{label}</p>
          {payload.map((entry, index) => (
            <p key={index} className="text-sm" style={{ color: entry.color }}>
              {entry.name}: {entry.value}
              {entry.name.includes('Risk') || entry.name === 'avg' ? '%' : ''}
            </p>
          ))}
        </div>
      );
    }
    return null;
  };

  return (
    <div className="space-y-6 animate-fade-in" data-testid="analytics-page">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
            Analytics & Reports
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Threat analysis and security metrics
          </p>
        </div>
        
        <div className="flex items-center gap-3">
          <Select value={period} onValueChange={setPeriod}>
            <SelectTrigger className="w-36 bg-slate-900/50 border-slate-800" data-testid="period-selector">
              <SelectValue placeholder="Period" />
            </SelectTrigger>
            <SelectContent className="bg-slate-900 border-slate-800">
              <SelectItem value="1">Last 24 Hours</SelectItem>
              <SelectItem value="7">Last 7 Days</SelectItem>
              <SelectItem value="14">Last 14 Days</SelectItem>
              <SelectItem value="30">Last 30 Days</SelectItem>
            </SelectContent>
          </Select>
          
          <Button
            variant="outline"
            className="bg-slate-900/50 border-slate-700"
            onClick={() => handleExport('csv')}
            data-testid="export-csv-btn"
          >
            <Download className="w-4 h-4 mr-2" />
            Export CSV
          </Button>
          
          <Button
            variant="outline"
            size="icon"
            className="bg-slate-900/50 border-slate-700"
            onClick={fetchAnalytics}
            data-testid="refresh-analytics-btn"
          >
            <RefreshCw className="w-4 h-4" />
          </Button>
        </div>
      </div>

      {/* Summary Stats */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card className="glass-card">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Total Threats</p>
                <p className="text-3xl font-bold text-white" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {loading ? <Skeleton className="h-9 w-16" /> : dashboardStats?.total_threats || 0}
                </p>
              </div>
              <Shield className="w-10 h-10 text-blue-400/30" />
            </div>
          </CardContent>
        </Card>
        
        <Card className="glass-card">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Active Threats</p>
                <p className="text-3xl font-bold text-red-400" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {loading ? <Skeleton className="h-9 w-16" /> : dashboardStats?.active_threats || 0}
                </p>
              </div>
              <AlertTriangle className="w-10 h-10 text-red-400/30" />
            </div>
          </CardContent>
        </Card>
        
        <Card className="glass-card">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Total Devices</p>
                <p className="text-3xl font-bold text-white" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {loading ? <Skeleton className="h-9 w-16" /> : dashboardStats?.total_devices || 0}
                </p>
              </div>
              <Activity className="w-10 h-10 text-emerald-400/30" />
            </div>
          </CardContent>
        </Card>
        
        <Card className="glass-card">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Avg Risk Score</p>
                <p className={`text-3xl font-bold ${
                  (dashboardStats?.average_risk || 0) <= 20 ? 'text-emerald-400' :
                  (dashboardStats?.average_risk || 0) <= 50 ? 'text-amber-400' :
                  (dashboardStats?.average_risk || 0) <= 80 ? 'text-orange-400' : 'text-red-400'
                }`} style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {loading ? <Skeleton className="h-9 w-16" /> : `${Math.round(dashboardStats?.average_risk || 0)}%`}
                </p>
              </div>
              <TrendingUp className="w-10 h-10 text-amber-400/30" />
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Risk Trend Chart */}
        <Card className="glass-card lg:col-span-2">
          <CardHeader className="pb-2">
            <CardTitle className="text-lg font-semibold text-slate-200 flex items-center gap-2" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
              <TrendingUp className="w-5 h-5 text-blue-400" />
              Risk Score Trend
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="h-72">
              {loading ? (
                <Skeleton className="w-full h-full" />
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={riskTrend}>
                    <defs>
                      <linearGradient id="avgGradient" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3}/>
                        <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.1)" />
                    <XAxis 
                      dataKey="date" 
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
                    <Legend 
                      wrapperStyle={{ paddingTop: '20px' }}
                      formatter={(value) => <span className="text-slate-400 text-sm">{value}</span>}
                    />
                    <Area
                      type="monotone"
                      dataKey="avg"
                      name="Avg Risk"
                      stroke="#3b82f6"
                      strokeWidth={2}
                      fill="url(#avgGradient)"
                    />
                    <Line
                      type="monotone"
                      dataKey="max"
                      name="Max Risk"
                      stroke="#ef4444"
                      strokeWidth={1}
                      strokeDasharray="5 5"
                      dot={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="min"
                      name="Min Risk"
                      stroke="#10b981"
                      strokeWidth={1}
                      strokeDasharray="5 5"
                      dot={false}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Threat Distribution Pie Chart */}
        <Card className="glass-card">
          <CardHeader className="pb-2">
            <CardTitle className="text-lg font-semibold text-slate-200 flex items-center gap-2" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
              <PieChart className="w-5 h-5 text-amber-400" />
              Threat Distribution
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="h-64">
              {loading ? (
                <Skeleton className="w-full h-full" />
              ) : threatDistribution.length === 0 ? (
                <div className="h-full flex items-center justify-center text-slate-500">
                  No threat data available
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <RechartsPie>
                    <Pie
                      data={threatDistribution}
                      cx="50%"
                      cy="50%"
                      innerRadius={60}
                      outerRadius={90}
                      paddingAngle={2}
                      dataKey="count"
                      nameKey="type"
                      label={({ type, percent }) => `${type} ${(percent * 100).toFixed(0)}%`}
                      labelLine={{ stroke: '#64748b', strokeWidth: 1 }}
                    >
                      {threatDistribution.map((entry, index) => (
                        <Cell 
                          key={`cell-${index}`} 
                          fill={COLORS[index % COLORS.length]}
                          stroke="rgba(0,0,0,0.3)"
                        />
                      ))}
                    </Pie>
                    <Tooltip 
                      content={({ active, payload }) => {
                        if (active && payload && payload.length) {
                          return (
                            <div className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 shadow-lg">
                              <p className="text-sm text-slate-200">
                                {payload[0].name}: {payload[0].value} threats
                              </p>
                            </div>
                          );
                        }
                        return null;
                      }}
                    />
                  </RechartsPie>
                </ResponsiveContainer>
              )}
            </div>
            {/* Legend */}
            <div className="flex flex-wrap justify-center gap-4 mt-4">
              {threatDistribution.map((item, index) => (
                <div key={item.type} className="flex items-center gap-2">
                  <div 
                    className="w-3 h-3 rounded-full" 
                    style={{ backgroundColor: COLORS[index % COLORS.length] }}
                  />
                  <span className="text-xs text-slate-400">{item.type}</span>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* Top Threatening Devices */}
        <Card className="glass-card">
          <CardHeader className="pb-2">
            <CardTitle className="text-lg font-semibold text-slate-200 flex items-center gap-2" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
              <BarChart3 className="w-5 h-5 text-red-400" />
              Top Threatening Devices
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="h-64">
              {loading ? (
                <Skeleton className="w-full h-full" />
              ) : topDevices.length === 0 ? (
                <div className="h-full flex items-center justify-center text-slate-500">
                  No device threat data
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart 
                    data={topDevices} 
                    layout="vertical"
                    margin={{ left: 20 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.1)" horizontal={false} />
                    <XAxis type="number" stroke="#64748b" fontSize={11} />
                    <YAxis 
                      type="category" 
                      dataKey="name" 
                      stroke="#64748b" 
                      fontSize={10}
                      width={100}
                      tickLine={false}
                    />
                    <Tooltip content={<CustomTooltip />} />
                    <Bar 
                      dataKey="threat_count" 
                      name="Threats"
                      fill="#ef4444"
                      radius={[0, 4, 4, 0]}
                    />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
            {/* Device List */}
            <div className="mt-4 space-y-2">
              {topDevices.slice(0, 3).map((device, index) => (
                <div 
                  key={device.device_id}
                  className="flex items-center justify-between p-2 bg-slate-950/30 rounded-lg"
                >
                  <div className="flex items-center gap-2">
                    <span className={`w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold ${
                      index === 0 ? 'bg-red-500/20 text-red-400' :
                      index === 1 ? 'bg-orange-500/20 text-orange-400' :
                      'bg-amber-500/20 text-amber-400'
                    }`}>
                      {index + 1}
                    </span>
                    <span className="text-sm text-slate-300">{device.name}</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="text-xs text-slate-500">{device.threat_count} threats</span>
                    <Badge variant="outline" className={`
                      ${device.avg_risk >= 70 ? 'risk-critical' :
                        device.avg_risk >= 50 ? 'risk-high' :
                        device.avg_risk >= 30 ? 'risk-medium' : 'risk-low'} border text-xs
                    `}>
                      {Math.round(device.avg_risk)}%
                    </Badge>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
};

export default Analytics;
