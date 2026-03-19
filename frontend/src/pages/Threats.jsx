import { useState, useEffect, useCallback } from 'react';
import { useOutletContext } from 'react-router-dom';
import { 
  ShieldAlert, 
  Bell, 
  Filter, 
  Check, 
  CheckCheck,
  Clock,
  FileWarning,
  Network,
  Bug,
  FileCode,
  RefreshCw,
  Trash2
} from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { threatAPI, alertAPI } from '@/services/api';
import { toast } from 'sonner';

// Severity badge component
const SeverityBadge = ({ severity }) => {
  const classes = {
    LOW: 'risk-low border',
    MEDIUM: 'risk-medium border',
    HIGH: 'risk-high border',
    CRITICAL: 'risk-critical border animate-pulse',
  };

  return (
    <Badge variant="outline" className={`${classes[severity]} px-2.5 py-0.5`}>
      {severity}
    </Badge>
  );
};

// Threat type icon
const ThreatTypeIcon = ({ type }) => {
  const icons = {
    MALWARE: { icon: Bug, color: 'text-red-400' },
    EXFILTRATION: { icon: Network, color: 'text-orange-400' },
    SUSPICIOUS: { icon: FileWarning, color: 'text-amber-400' },
    POLICY: { icon: FileCode, color: 'text-blue-400' },
  };

  const { icon: Icon, color } = icons[type] || icons.SUSPICIOUS;

  return <Icon className={`w-4 h-4 ${color}`} />;
};

// Priority indicator
const PriorityIndicator = ({ priority }) => {
  const colors = {
    5: 'bg-red-500',
    4: 'bg-orange-500',
    3: 'bg-amber-500',
    2: 'bg-blue-500',
    1: 'bg-slate-500',
  };

  return (
    <div className="flex items-center gap-1">
      <div className={`w-2 h-2 rounded-full ${colors[priority] || colors[1]}`} />
      <span className="text-xs text-slate-400">P{priority}</span>
    </div>
  );
};

export const Threats = () => {
  const { refreshTrigger, onRefresh } = useOutletContext();
  
  const [loading, setLoading] = useState(true);
  const [threats, setThreats] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState(null);
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [filter, setFilter] = useState({ severity: 'all', type: 'all' });

  const fetchData = useCallback(async () => {
    try {
      const [threatsRes, alertsRes, statsRes] = await Promise.all([
        threatAPI.getAll({ limit: 100 }),
        alertAPI.getAll({ limit: 50 }),
        threatAPI.getStats(),
      ]);

      setThreats(threatsRes.data.threats || []);
      setAlerts(alertsRes.data.alerts || []);
      setStats(statsRes.data);
    } catch (error) {
      console.error('Failed to fetch threats:', error);
      toast.error('Failed to load threats');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData, refreshTrigger]);

  const handleAcknowledgeThreat = async (threatId) => {
    try {
      await threatAPI.acknowledge(threatId);
      toast.success('Threat acknowledged');
      fetchData();
    } catch (error) {
      toast.error('Failed to acknowledge threat');
    }
  };

  const handleResolveThreat = async (threatId) => {
    try {
      await threatAPI.resolve(threatId);
      toast.success('Threat resolved');
      fetchData();
    } catch (error) {
      toast.error('Failed to resolve threat');
    }
  };

  const handleAcknowledgeAlert = async (alertId) => {
    try {
      await alertAPI.acknowledge(alertId);
      toast.success('Alert acknowledged');
      fetchData();
      onRefresh?.();
    } catch (error) {
      toast.error('Failed to acknowledge alert');
    }
  };

  const handleDeleteAlert = async (alertId) => {
    try {
      await alertAPI.delete(alertId);
      toast.success('Alert deleted');
      fetchData();
      onRefresh?.();
    } catch (error) {
      toast.error('Failed to delete alert');
    }
  };

  const filteredThreats = threats.filter(threat => {
    if (filter.severity !== 'all' && threat.severity !== filter.severity) return false;
    if (filter.type !== 'all' && threat.threat_type !== filter.type) return false;
    return true;
  });

  return (
    <div className="space-y-6 animate-fade-in" data-testid="threats-page">
      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card className="glass-card">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Total Threats</p>
                <p className="text-2xl font-bold text-white" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {stats?.total || 0}
                </p>
              </div>
              <ShieldAlert className="w-8 h-8 text-blue-400 opacity-50" />
            </div>
          </CardContent>
        </Card>
        <Card className="glass-card">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Unacknowledged</p>
                <p className="text-2xl font-bold text-red-400" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {stats?.unacknowledged || 0}
                </p>
              </div>
              <Bell className="w-8 h-8 text-red-400 opacity-50" />
            </div>
          </CardContent>
        </Card>
        <Card className="glass-card">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Critical</p>
                <p className="text-2xl font-bold text-red-400" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {stats?.by_severity?.CRITICAL || 0}
                </p>
              </div>
              <Bug className="w-8 h-8 text-red-400 opacity-50" />
            </div>
          </CardContent>
        </Card>
        <Card className="glass-card">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">High</p>
                <p className="text-2xl font-bold text-orange-400" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {stats?.by_severity?.HIGH || 0}
                </p>
              </div>
              <FileWarning className="w-8 h-8 text-orange-400 opacity-50" />
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Main Content Tabs */}
      <Tabs defaultValue="threats" className="space-y-4">
        <TabsList className="bg-slate-900/50 border border-slate-800">
          <TabsTrigger value="threats" className="data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400">
            <ShieldAlert className="w-4 h-4 mr-2" />
            Threats
          </TabsTrigger>
          <TabsTrigger value="alerts" className="data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400">
            <Bell className="w-4 h-4 mr-2" />
            Alerts
            {alerts.filter(a => !a.read).length > 0 && (
              <Badge className="ml-2 bg-red-500 text-white">
                {alerts.filter(a => !a.read).length}
              </Badge>
            )}
          </TabsTrigger>
        </TabsList>

        {/* Threats Tab */}
        <TabsContent value="threats">
          <Card className="glass-card">
            <CardHeader className="flex flex-row items-center justify-between pb-2">
              <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                Threat Log
              </CardTitle>
              <div className="flex items-center gap-2">
                <Select value={filter.severity} onValueChange={(v) => setFilter(f => ({ ...f, severity: v }))}>
                  <SelectTrigger className="w-32 bg-slate-900/50 border-slate-800" data-testid="severity-filter">
                    <SelectValue placeholder="Severity" />
                  </SelectTrigger>
                  <SelectContent className="bg-slate-900 border-slate-800">
                    <SelectItem value="all">All Severity</SelectItem>
                    <SelectItem value="CRITICAL">Critical</SelectItem>
                    <SelectItem value="HIGH">High</SelectItem>
                    <SelectItem value="MEDIUM">Medium</SelectItem>
                    <SelectItem value="LOW">Low</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={filter.type} onValueChange={(v) => setFilter(f => ({ ...f, type: v }))}>
                  <SelectTrigger className="w-36 bg-slate-900/50 border-slate-800" data-testid="type-filter">
                    <SelectValue placeholder="Type" />
                  </SelectTrigger>
                  <SelectContent className="bg-slate-900 border-slate-800">
                    <SelectItem value="all">All Types</SelectItem>
                    <SelectItem value="MALWARE">Malware</SelectItem>
                    <SelectItem value="EXFILTRATION">Exfiltration</SelectItem>
                    <SelectItem value="SUSPICIOUS">Suspicious</SelectItem>
                    <SelectItem value="POLICY">Policy</SelectItem>
                  </SelectContent>
                </Select>
                <Button
                  variant="outline"
                  size="icon"
                  className="bg-slate-900/50 border-slate-800"
                  onClick={fetchData}
                  data-testid="refresh-threats-btn"
                >
                  <RefreshCw className="w-4 h-4" />
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="space-y-3">
                  {[...Array(5)].map((_, i) => (
                    <Skeleton key={i} className="h-12 w-full" />
                  ))}
                </div>
              ) : filteredThreats.length === 0 ? (
                <div className="text-center py-12 text-slate-500">
                  <ShieldAlert className="w-16 h-16 mx-auto mb-4 opacity-30" />
                  <p className="text-lg">No threats found</p>
                  <p className="text-sm">System is secure</p>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table className="threat-table">
                    <TableHeader>
                      <TableRow className="border-slate-800 hover:bg-transparent">
                        <TableHead className="text-slate-400">Time</TableHead>
                        <TableHead className="text-slate-400">Type</TableHead>
                        <TableHead className="text-slate-400">Name</TableHead>
                        <TableHead className="text-slate-400">File</TableHead>
                        <TableHead className="text-slate-400">Score</TableHead>
                        <TableHead className="text-slate-400">Severity</TableHead>
                        <TableHead className="text-slate-400">Status</TableHead>
                        <TableHead className="text-slate-400 text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredThreats.map((threat) => (
                        <TableRow 
                          key={threat.threat_id} 
                          className="border-slate-800/50 cursor-pointer"
                          onClick={() => setSelectedThreat(threat)}
                          data-testid={`threat-row-${threat.threat_id}`}
                        >
                          <TableCell className="text-slate-400 text-sm">
                            <div className="flex items-center gap-1">
                              <Clock className="w-3 h-3" />
                              {new Date(threat.timestamp).toLocaleString()}
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-2">
                              <ThreatTypeIcon type={threat.threat_type} />
                              <span className="text-sm text-slate-300">{threat.threat_type}</span>
                            </div>
                          </TableCell>
                          <TableCell className="text-slate-200 font-medium">
                            {threat.threat_name}
                          </TableCell>
                          <TableCell className="text-slate-400 font-mono text-xs">
                            {threat.file_name || '-'}
                          </TableCell>
                          <TableCell>
                            <span className={`font-bold ${
                              threat.risk_score >= 80 ? 'text-red-400' :
                              threat.risk_score >= 50 ? 'text-orange-400' :
                              threat.risk_score >= 20 ? 'text-amber-400' : 'text-emerald-400'
                            }`} style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                              {threat.risk_score}
                            </span>
                          </TableCell>
                          <TableCell>
                            <SeverityBadge severity={threat.severity} />
                          </TableCell>
                          <TableCell>
                            {threat.user_acknowledged ? (
                              <Badge variant="outline" className="bg-emerald-500/10 text-emerald-400 border-emerald-500/30">
                                <CheckCheck className="w-3 h-3 mr-1" />
                                Resolved
                              </Badge>
                            ) : (
                              <Badge variant="outline" className="bg-amber-500/10 text-amber-400 border-amber-500/30">
                                Pending
                              </Badge>
                            )}
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-1">
                              {!threat.user_acknowledged && (
                                <>
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    className="h-8 text-emerald-400 hover:text-emerald-300 hover:bg-emerald-500/10"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      handleResolveThreat(threat.threat_id);
                                    }}
                                    data-testid={`resolve-threat-${threat.threat_id}`}
                                  >
                                    <Check className="w-4 h-4 mr-1" />
                                    Resolve
                                  </Button>
                                </>
                              )}
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Alerts Tab */}
        <TabsContent value="alerts">
          <Card className="glass-card">
            <CardHeader className="pb-2">
              <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                Alert Center
              </CardTitle>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="space-y-3">
                  {[...Array(5)].map((_, i) => (
                    <Skeleton key={i} className="h-16 w-full" />
                  ))}
                </div>
              ) : alerts.length === 0 ? (
                <div className="text-center py-12 text-slate-500">
                  <Bell className="w-16 h-16 mx-auto mb-4 opacity-30" />
                  <p className="text-lg">No alerts</p>
                  <p className="text-sm">All clear</p>
                </div>
              ) : (
                <div className="space-y-2">
                  {alerts.map((alert) => (
                    <div
                      key={alert.alert_id}
                      className={`p-4 rounded-lg border transition-all ${
                        alert.read 
                          ? 'bg-slate-900/30 border-slate-800/50' 
                          : 'bg-slate-900/50 border-slate-700'
                      }`}
                      data-testid={`alert-item-${alert.alert_id}`}
                    >
                      <div className="flex items-start justify-between gap-4">
                        <div className="flex items-start gap-3">
                          <div className={`w-1 h-12 rounded-full ${
                            alert.priority === 5 ? 'bg-red-500' :
                            alert.priority === 4 ? 'bg-orange-500' :
                            alert.priority === 3 ? 'bg-amber-500' : 'bg-blue-500'
                          }`} />
                          <div>
                            <div className="flex items-center gap-2">
                              <PriorityIndicator priority={alert.priority} />
                              <h4 className={`font-medium ${
                                alert.priority >= 4 ? 'text-red-400' :
                                alert.priority >= 3 ? 'text-amber-400' : 'text-slate-200'
                              }`}>
                                {alert.title}
                              </h4>
                              {!alert.read && (
                                <Badge className="bg-blue-500/20 text-blue-400 text-xs">New</Badge>
                              )}
                            </div>
                            <p className="text-sm text-slate-400 mt-1">{alert.message}</p>
                            <div className="flex items-center gap-3 mt-2 text-xs text-slate-500">
                              <span className="flex items-center gap-1">
                                <Clock className="w-3 h-3" />
                                {new Date(alert.timestamp).toLocaleString()}
                              </span>
                              {alert.acknowledged_by && (
                                <span className="text-emerald-400">
                                  Acknowledged by {alert.acknowledged_by}
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-1">
                          {!alert.acknowledged_by && (
                            <Button
                              size="sm"
                              variant="ghost"
                              className="text-emerald-400 hover:text-emerald-300 hover:bg-emerald-500/10"
                              onClick={() => handleAcknowledgeAlert(alert.alert_id)}
                              data-testid={`ack-alert-${alert.alert_id}`}
                            >
                              <Check className="w-4 h-4" />
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-red-400 hover:text-red-300 hover:bg-red-500/10"
                            onClick={() => handleDeleteAlert(alert.alert_id)}
                            data-testid={`delete-alert-${alert.alert_id}`}
                          >
                            <Trash2 className="w-4 h-4" />
                          </Button>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Threat Detail Dialog */}
      <Dialog open={!!selectedThreat} onOpenChange={() => setSelectedThreat(null)}>
        <DialogContent className="bg-slate-900 border-slate-800 max-w-2xl">
          <DialogHeader>
            <DialogTitle className="text-xl font-bold text-slate-200 flex items-center gap-2" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
              <ThreatTypeIcon type={selectedThreat?.threat_type} />
              {selectedThreat?.threat_name}
            </DialogTitle>
            <DialogDescription className="text-slate-400">
              Threat ID: <span className="font-mono text-xs">{selectedThreat?.threat_id}</span>
            </DialogDescription>
          </DialogHeader>
          
          {selectedThreat && (
            <div className="space-y-4 mt-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-1">
                  <label className="text-xs text-slate-500 uppercase tracking-wider">Severity</label>
                  <div><SeverityBadge severity={selectedThreat.severity} /></div>
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-500 uppercase tracking-wider">Risk Score</label>
                  <p className={`text-2xl font-bold ${
                    selectedThreat.risk_score >= 80 ? 'text-red-400' :
                    selectedThreat.risk_score >= 50 ? 'text-orange-400' : 'text-amber-400'
                  }`} style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                    {selectedThreat.risk_score}
                  </p>
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-500 uppercase tracking-wider">Detection Method</label>
                  <p className="text-slate-300">{selectedThreat.detection_method}</p>
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-500 uppercase tracking-wider">Timestamp</label>
                  <p className="text-slate-300">{new Date(selectedThreat.timestamp).toLocaleString()}</p>
                </div>
              </div>

              {selectedThreat.file_name && (
                <div className="space-y-1">
                  <label className="text-xs text-slate-500 uppercase tracking-wider">File</label>
                  <div className="bg-slate-950/50 rounded-lg p-3 font-mono text-sm">
                    <p className="text-slate-300">{selectedThreat.file_name}</p>
                    {selectedThreat.file_path && (
                      <p className="text-slate-500 text-xs mt-1">{selectedThreat.file_path}</p>
                    )}
                    {selectedThreat.file_hash && (
                      <p className="text-slate-500 text-xs mt-1 break-all">Hash: {selectedThreat.file_hash}</p>
                    )}
                  </div>
                </div>
              )}

              {selectedThreat.details && Object.keys(selectedThreat.details).length > 0 && (
                <div className="space-y-1">
                  <label className="text-xs text-slate-500 uppercase tracking-wider">Details</label>
                  <div className="bg-slate-950/50 rounded-lg p-3">
                    <pre className="text-xs text-slate-400 overflow-auto">
                      {JSON.stringify(selectedThreat.details, null, 2)}
                    </pre>
                  </div>
                </div>
              )}

              <div className="flex justify-end gap-2 pt-4">
                {!selectedThreat.user_acknowledged && (
                  <Button
                    className="bg-emerald-600 hover:bg-emerald-500"
                    onClick={() => {
                      handleResolveThreat(selectedThreat.threat_id);
                      setSelectedThreat(null);
                    }}
                  >
                    <Check className="w-4 h-4 mr-2" />
                    Resolve Threat
                  </Button>
                )}
                <Button
                  variant="outline"
                  className="border-slate-700"
                  onClick={() => setSelectedThreat(null)}
                >
                  Close
                </Button>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
};

export default Threats;
