import { useState, useEffect, useCallback, useRef } from 'react';
import { useOutletContext } from 'react-router-dom';
import { 
  Usb, 
  Shield,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  Check,
  X,
  Eye,
  Trash2,
  Plus,
  Minus,
  RefreshCw,
  Clock,
  HardDrive,
  Activity,
  Search,
  FileText,
  FilePlus,
  FileEdit,
  FileMinus,
  Copy,
  Clipboard,
  ArrowRight,
  AlertTriangle,
  Zap,
  Pause,
  Play,
  Wifi
} from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Skeleton } from '@/components/ui/skeleton';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { deviceAPI, listAPI, threatAPI, activityAPI, simulationAPI } from '@/services/api';
import wsService from '@/services/websocket';
import { toast } from 'sonner';

// Trust level badge
const TrustBadge = ({ level }) => {
  const config = {
    TRUSTED: { icon: ShieldCheck, color: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30' },
    UNKNOWN: { icon: Shield, color: 'text-slate-400 bg-slate-500/10 border-slate-500/30' },
    SUSPICIOUS: { icon: ShieldAlert, color: 'text-amber-400 bg-amber-500/10 border-amber-500/30' },
    BLOCKED: { icon: ShieldX, color: 'text-red-400 bg-red-500/10 border-red-500/30' },
  };

  const { icon: Icon, color } = config[level] || config.UNKNOWN;

  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium border ${color}`}>
      <Icon className="w-3.5 h-3.5" />
      {level}
    </span>
  );
};

// Status badge
const StatusBadge = ({ status }) => {
  const config = {
    ACTIVE: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
    DISCONNECTED: 'bg-slate-500/10 text-slate-400 border-slate-500/30',
    BLOCKED: 'bg-red-500/10 text-red-400 border-red-500/30',
    MONITORING: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
  };

  return (
    <Badge variant="outline" className={`${config[status] || config.DISCONNECTED} border`}>
      {status}
    </Badge>
  );
};

// Risk bar component
const RiskBar = ({ score }) => {
  const getColor = () => {
    if (score <= 20) return 'bg-emerald-500';
    if (score <= 50) return 'bg-amber-500';
    if (score <= 80) return 'bg-orange-500';
    return 'bg-red-500';
  };

  return (
    <div className="flex items-center gap-2">
      <div className="w-24 h-2 bg-slate-800 rounded-full overflow-hidden">
        <div 
          className={`h-full ${getColor()} rounded-full transition-all`}
          style={{ width: `${score}%` }}
        />
      </div>
      <span className={`text-sm font-medium ${
        score <= 20 ? 'text-emerald-400' :
        score <= 50 ? 'text-amber-400' :
        score <= 80 ? 'text-orange-400' : 'text-red-400'
      }`}>
        {score}%
      </span>
    </div>
  );
};

// Operation icon mapping
const getOperationIcon = (operation) => {
  const icons = {
    CREATE: { icon: FilePlus, color: 'text-emerald-400', bg: 'bg-emerald-500/10' },
    UPDATE: { icon: FileEdit, color: 'text-blue-400', bg: 'bg-blue-500/10' },
    MODIFY: { icon: FileEdit, color: 'text-amber-400', bg: 'bg-amber-500/10' },
    COPY: { icon: Copy, color: 'text-cyan-400', bg: 'bg-cyan-500/10' },
    PASTE: { icon: Clipboard, color: 'text-purple-400', bg: 'bg-purple-500/10' },
    DELETE: { icon: Trash2, color: 'text-red-400', bg: 'bg-red-500/10' },
    RENAME: { icon: ArrowRight, color: 'text-orange-400', bg: 'bg-orange-500/10' },
    MOVE: { icon: ArrowRight, color: 'text-indigo-400', bg: 'bg-indigo-500/10' },
  };
  return icons[operation] || { icon: FileText, color: 'text-slate-400', bg: 'bg-slate-500/10' };
};

// Format file size
const formatFileSize = (bytes) => {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
};

// File Activity Item component
const FileActivityItem = ({ activity, isNew }) => {
  const { icon: Icon, color, bg } = getOperationIcon(activity.operation);
  
  return (
    <div 
      className={`flex items-start gap-3 p-3 rounded-lg border transition-all duration-300 ${
        isNew ? 'bg-blue-500/5 border-blue-500/30 animate-pulse' : 
        activity.is_suspicious ? 'bg-red-500/5 border-red-500/30' : 
        'bg-slate-950/30 border-slate-800/50'
      }`}
    >
      <div className={`w-8 h-8 rounded-lg ${bg} flex items-center justify-center flex-shrink-0`}>
        <Icon className={`w-4 h-4 ${color}`} />
      </div>
      
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2 flex-wrap">
          <Badge variant="outline" className={`${color} border-current/30 bg-current/10 text-xs`}>
            {activity.operation}
          </Badge>
          {activity.is_suspicious && (
            <Badge variant="outline" className="text-red-400 border-red-500/30 bg-red-500/10 text-xs">
              <AlertTriangle className="w-3 h-3 mr-1" />
              Suspicious
            </Badge>
          )}
          {isNew && (
            <Badge className="bg-blue-500 text-white text-xs animate-pulse">NEW</Badge>
          )}
        </div>
        
        <p className="text-sm font-medium text-slate-200 mt-1 truncate">{activity.file_name}</p>
        <p className="text-xs text-slate-500 truncate">{activity.file_path}</p>
        
        <div className="flex items-center gap-3 mt-1 text-xs text-slate-500">
          <span>{formatFileSize(activity.file_size)}</span>
          <span className="flex items-center gap-1">
            <Clock className="w-3 h-3" />
            {new Date(activity.timestamp).toLocaleTimeString()}
          </span>
        </div>
      </div>
      
      {activity.risk_contribution > 0 && (
        <div className="text-right flex-shrink-0">
          <span className="text-lg font-bold text-red-400" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
            +{activity.risk_contribution}
          </span>
          <p className="text-xs text-slate-500">risk</p>
        </div>
      )}
    </div>
  );
};

// Device Detail Panel Component
const DeviceDetailPanel = ({ 
  device, 
  onClose, 
  onAction, 
  onWhitelist, 
  onBlacklist, 
  onDelete 
}) => {
  const [activeTab, setActiveTab] = useState('info');
  const [deviceThreats, setDeviceThreats] = useState([]);
  const [deviceActivities, setDeviceActivities] = useState([]);
  const [activityStats, setActivityStats] = useState({ total: 0, suspicious: 0 });
  const [isPaused, setIsPaused] = useState(false);
  const [newActivityIds, setNewActivityIds] = useState(new Set());
  const [simulating, setSimulating] = useState(false);

  // Fetch device threats
  useEffect(() => {
    if (device) {
      threatAPI.getAll({ device_id: device.device_id, limit: 10 })
        .then(res => setDeviceThreats(res.data.threats || []))
        .catch(console.error);
    }
  }, [device]);

  // Fetch device activities
  const fetchDeviceActivities = useCallback(() => {
    if (device) {
      activityAPI.getByDevice(device.device_id, 50)
        .then(res => {
          setDeviceActivities(res.data.activities || []);
          const suspicious = (res.data.activities || []).filter(a => a.is_suspicious).length;
          setActivityStats({ total: res.data.activities?.length || 0, suspicious });
        })
        .catch(console.error);
    }
  }, [device]);

  useEffect(() => {
    fetchDeviceActivities();
  }, [fetchDeviceActivities]);

  // Listen for real-time file activities for this device
  useEffect(() => {
    if (!device || isPaused) return;

    const handleFileActivity = (data) => {
      // Only process activities for this device
      if (data.device_id !== device.device_id) return;
      
      // Show toast notification
      if (data.is_suspicious) {
        toast.warning(`Suspicious: ${data.operation}`, {
          description: `${data.file_name} (+${data.risk_contribution} risk)`,
          duration: 5000,
        });
      } else {
        toast.info(`File ${data.operation}`, {
          description: data.file_name,
          duration: 3000,
        });
      }
      
      // Add to activities list
      setDeviceActivities(prev => [data, ...prev.slice(0, 49)]);
      
      // Update stats
      setActivityStats(prev => ({
        total: prev.total + 1,
        suspicious: data.is_suspicious ? prev.suspicious + 1 : prev.suspicious
      }));
      
      // Mark as new
      setNewActivityIds(prev => new Set([...prev, data.activity_id]));
      setTimeout(() => {
        setNewActivityIds(prev => {
          const next = new Set(prev);
          next.delete(data.activity_id);
          return next;
        });
      }, 3000);
    };

    const unsubActivity = wsService.on('FILE_ACTIVITY', handleFileActivity);
    return () => unsubActivity();
  }, [device, isPaused]);

  const handleSimulateActivity = async () => {
    if (!device) return;
    setSimulating(true);
    try {
      await simulationAPI.createActivity(device.device_id);
    } catch (error) {
      toast.error('Simulation Failed', { description: error.response?.data?.detail || error.message });
    } finally {
      setSimulating(false);
    }
  };

  const handleClearActivities = async () => {
    if (!device) return;
    try {
      await activityAPI.clear(device.device_id);
      setDeviceActivities([]);
      setActivityStats({ total: 0, suspicious: 0 });
      toast.success('Activity history cleared');
    } catch (error) {
      toast.error('Failed to clear activities');
    }
  };

  if (!device) return null;

  return (
    <DialogContent className="bg-slate-900 border-slate-800 max-w-4xl max-h-[90vh] overflow-hidden flex flex-col">
      <DialogHeader>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-blue-500/20 to-blue-600/10 border border-blue-500/30 flex items-center justify-center">
              <Usb className="w-6 h-6 text-blue-400" />
            </div>
            <div>
              <DialogTitle className="text-xl font-bold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                {device.vendor} {device.product}
              </DialogTitle>
              <DialogDescription asChild>
                <div className="text-slate-400 flex items-center gap-2">
                  <span className="font-mono text-xs">{device.device_id}</span>
                  <StatusBadge status={device.status} />
                </div>
              </DialogDescription>
            </div>
          </div>
          
          {/* Real-time indicator */}
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-800/50 border border-slate-700">
            <div className={`w-2 h-2 rounded-full ${isPaused ? 'bg-amber-400' : 'bg-emerald-400 animate-pulse'}`} />
            <span className={`text-xs ${isPaused ? 'text-amber-400' : 'text-emerald-400'}`}>
              {isPaused ? 'Paused' : 'Live'}
            </span>
          </div>
        </div>
      </DialogHeader>
      
      <Tabs value={activeTab} onValueChange={setActiveTab} className="flex-1 flex flex-col min-h-0">
        <TabsList className="bg-slate-800/50 border border-slate-700 self-start">
          <TabsTrigger value="info" className="data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400">
            <Shield className="w-4 h-4 mr-2" />
            Device Info
          </TabsTrigger>
          <TabsTrigger value="activity" className="data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400">
            <Activity className="w-4 h-4 mr-2" />
            File Activity
            {activityStats.total > 0 && (
              <Badge className="ml-2 bg-blue-500/20 text-blue-400 text-xs">{activityStats.total}</Badge>
            )}
          </TabsTrigger>
          <TabsTrigger value="threats" className="data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400">
            <ShieldAlert className="w-4 h-4 mr-2" />
            Threats
            {deviceThreats.length > 0 && (
              <Badge className="ml-2 bg-red-500/20 text-red-400 text-xs">{deviceThreats.length}</Badge>
            )}
          </TabsTrigger>
        </TabsList>

        {/* Device Info Tab */}
        <TabsContent value="info" className="flex-1 overflow-auto mt-4">
          <div className="space-y-4">
            {/* Device Properties */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="space-y-1">
                <label className="text-xs text-slate-500 uppercase tracking-wider">Status</label>
                <div><StatusBadge status={device.status} /></div>
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-500 uppercase tracking-wider">Trust Level</label>
                <div><TrustBadge level={device.trust_level} /></div>
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-500 uppercase tracking-wider">Type</label>
                <p className="text-slate-300">{device.device_type}</p>
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-500 uppercase tracking-wider">Capacity</label>
                <p className="text-slate-300">{device.capacity}</p>
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-500 uppercase tracking-wider">Serial</label>
                <p className="text-slate-300 font-mono text-xs">{device.serial}</p>
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-500 uppercase tracking-wider">Connections</label>
                <p className="text-slate-300">{device.connection_count}</p>
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-500 uppercase tracking-wider">First Seen</label>
                <p className="text-slate-300 text-sm">{new Date(device.first_seen).toLocaleString()}</p>
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-500 uppercase tracking-wider">Last Seen</label>
                <p className="text-slate-300 text-sm">{new Date(device.last_seen).toLocaleString()}</p>
              </div>
            </div>

            {/* Risk Score */}
            <div className="bg-slate-950/50 rounded-lg p-4">
              <div className="flex items-center justify-between mb-3">
                <span className="text-sm text-slate-400">Current Risk Score</span>
                <span className={`text-3xl font-bold ${
                  device.average_risk <= 20 ? 'text-emerald-400' :
                  device.average_risk <= 50 ? 'text-amber-400' :
                  device.average_risk <= 80 ? 'text-orange-400' : 'text-red-400'
                }`} style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {device.average_risk}%
                </span>
              </div>
              <Progress value={device.average_risk} className="h-2 bg-slate-800" />
              <div className="flex justify-between mt-2 text-xs text-slate-500">
                <span>Low Risk</span>
                <span>Critical</span>
              </div>
            </div>

            {/* Device Actions */}
            <div className="flex flex-wrap gap-2 pt-4 border-t border-slate-800">
              <Button
                className="bg-emerald-600 hover:bg-emerald-500"
                onClick={() => onAction(device.device_id, 'approve')}
              >
                <Check className="w-4 h-4 mr-2" />
                Approve
              </Button>
              <Button
                variant="destructive"
                onClick={() => onAction(device.device_id, 'block')}
              >
                <X className="w-4 h-4 mr-2" />
                Block
              </Button>
              <Button
                variant="outline"
                className="border-amber-500/30 text-amber-400 hover:bg-amber-500/10"
                onClick={() => onAction(device.device_id, 'monitor')}
              >
                <Eye className="w-4 h-4 mr-2" />
                Monitor
              </Button>
              <div className="flex-1" />
              {!device.whitelisted && (
                <Button variant="outline" className="border-slate-700" onClick={() => onWhitelist(device.device_id)}>
                  <Plus className="w-4 h-4 mr-2" />
                  Whitelist
                </Button>
              )}
              {!device.blacklisted && (
                <Button variant="outline" className="border-red-500/30 text-red-400 hover:bg-red-500/10" onClick={() => onBlacklist(device.device_id)}>
                  <Minus className="w-4 h-4 mr-2" />
                  Blacklist
                </Button>
              )}
              <Button variant="ghost" className="text-red-400 hover:text-red-300 hover:bg-red-500/10" onClick={() => onDelete(device)}>
                <Trash2 className="w-4 h-4" />
              </Button>
            </div>
          </div>
        </TabsContent>

        {/* File Activity Tab */}
        <TabsContent value="activity" className="flex-1 flex flex-col min-h-0 mt-4">
          {/* Activity Stats & Controls */}
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-4">
              <div className="text-center">
                <p className="text-2xl font-bold text-white" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {activityStats.total}
                </p>
                <p className="text-xs text-slate-500">Total</p>
              </div>
              <div className="text-center">
                <p className="text-2xl font-bold text-red-400" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  {activityStats.suspicious}
                </p>
                <p className="text-xs text-slate-500">Suspicious</p>
              </div>
            </div>
            
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                className="border-slate-700 hover:bg-slate-800"
                onClick={fetchDeviceActivities}
              >
                <RefreshCw className="w-4 h-4 mr-2" />
                Refresh
              </Button>
              <Button
                variant="outline"
                size="sm"
                className={`border-slate-700 ${isPaused ? 'bg-amber-500/10 text-amber-400' : ''}`}
                onClick={() => setIsPaused(!isPaused)}
              >
                {isPaused ? <Play className="w-4 h-4 mr-2" /> : <Pause className="w-4 h-4 mr-2" />}
                {isPaused ? 'Resume' : 'Pause'}
              </Button>
              <Button
                variant="outline"
                size="sm"
                className="border-slate-700"
                onClick={handleSimulateActivity}
                disabled={simulating}
              >
                <Zap className="w-4 h-4 mr-2" />
                Simulate
              </Button>
              <Button
                variant="ghost"
                size="sm"
                className="text-red-400 hover:text-red-300 hover:bg-red-500/10"
                onClick={handleClearActivities}
              >
                <Trash2 className="w-4 h-4" />
              </Button>
            </div>
          </div>

          {/* Activity List */}
          <ScrollArea className="flex-1 pr-2">
            {deviceActivities.length === 0 ? (
              <div className="text-center py-12 text-slate-500">
                <Activity className="w-12 h-12 mx-auto mb-3 opacity-30" />
                <p className="text-sm">No file activities recorded for this device</p>
                <p className="text-xs mt-1">Activities will appear here in real-time</p>
                <Button
                  variant="outline"
                  size="sm"
                  className="mt-4 border-slate-700"
                  onClick={handleSimulateActivity}
                  disabled={simulating}
                >
                  <Zap className="w-4 h-4 mr-2" />
                  Simulate Activity
                </Button>
              </div>
            ) : (
              <div className="space-y-2">
                {deviceActivities.map((activity) => (
                  <FileActivityItem
                    key={activity.activity_id}
                    activity={activity}
                    isNew={newActivityIds.has(activity.activity_id)}
                  />
                ))}
              </div>
            )}
          </ScrollArea>
        </TabsContent>

        {/* Threats Tab */}
        <TabsContent value="threats" className="flex-1 overflow-auto mt-4">
          {deviceThreats.length === 0 ? (
            <div className="text-center py-12 text-slate-500">
              <ShieldCheck className="w-12 h-12 mx-auto mb-3 opacity-30" />
              <p className="text-sm">No threats detected from this device</p>
            </div>
          ) : (
            <div className="space-y-2">
              {deviceThreats.map((threat) => (
                <div 
                  key={threat.threat_id}
                  className="flex items-center justify-between p-3 bg-slate-950/30 rounded-lg border border-slate-800/50"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <Badge variant="outline" className={`
                        ${threat.severity === 'CRITICAL' ? 'risk-critical' :
                          threat.severity === 'HIGH' ? 'risk-high' :
                          threat.severity === 'MEDIUM' ? 'risk-medium' : 'risk-low'} border
                      `}>
                        {threat.severity}
                      </Badge>
                      <span className="text-sm font-medium text-slate-200">{threat.threat_name}</span>
                    </div>
                    <p className="text-xs text-slate-500 mt-1">{threat.file_name || 'No file associated'}</p>
                    <p className="text-xs text-slate-600">{new Date(threat.timestamp).toLocaleString()}</p>
                  </div>
                  <div className="text-right">
                    <span className={`text-xl font-bold ${
                      threat.risk_score >= 80 ? 'text-red-400' :
                      threat.risk_score >= 50 ? 'text-orange-400' : 'text-amber-400'
                    }`} style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                      {threat.risk_score}
                    </span>
                    <p className="text-xs text-slate-500">risk score</p>
                  </div>
                </div>
              ))}
            </div>
          )}
        </TabsContent>
      </Tabs>
    </DialogContent>
  );
};

export const Devices = () => {
  const { refreshTrigger, onRefresh } = useOutletContext();
  
  const [loading, setLoading] = useState(true);
  const [devices, setDevices] = useState([]);
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [filter, setFilter] = useState({ status: 'all', trust: 'all' });
  const [searchQuery, setSearchQuery] = useState('');
  const [deleteConfirm, setDeleteConfirm] = useState(null);

  const fetchDevices = useCallback(async () => {
    try {
      const params = { limit: 100 };
      if (filter.status !== 'all') params.status = filter.status;
      if (filter.trust !== 'all') params.trust_level = filter.trust;
      
      const response = await deviceAPI.getAll(params);
      setDevices(response.data.devices || []);
    } catch (error) {
      console.error('Failed to fetch devices:', error);
      toast.error('Failed to load devices');
    } finally {
      setLoading(false);
    }
  }, [filter]);

  useEffect(() => {
    fetchDevices();
  }, [fetchDevices, refreshTrigger]);

  // Listen for device events
  useEffect(() => {
    const handleDeviceConnected = (data) => {
      toast.success('Device Connected', {
        description: `${data.name} (${data.device_type})`,
      });
      fetchDevices();
    };

    const handleDeviceDisconnected = (data) => {
      toast.info('Device Disconnected', {
        description: `Device ${data.device_id}`,
      });
      fetchDevices();
    };

    const handleDeviceUpdated = (data) => {
      setDevices(prev => prev.map(d => d.device_id === data.device_id ? data : d));
      if (selectedDevice?.device_id === data.device_id) {
        setSelectedDevice(data);
      }
    };

    const unsubConnected = wsService.on('DEVICE_CONNECTED', handleDeviceConnected);
    const unsubDisconnected = wsService.on('DEVICE_DISCONNECTED', handleDeviceDisconnected);
    const unsubUpdated = wsService.on('DEVICE_UPDATED', handleDeviceUpdated);

    return () => {
      unsubConnected();
      unsubDisconnected();
      unsubUpdated();
    };
  }, [selectedDevice, fetchDevices]);

  const handleSelectDevice = async (device) => {
    // Fetch latest device data
    try {
      const response = await deviceAPI.getById(device.device_id);
      setSelectedDevice(response.data);
    } catch (error) {
      setSelectedDevice(device);
    }
  };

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
      fetchDevices();
      onRefresh?.();
      
      // Update selected device if it's the one being modified
      if (selectedDevice?.device_id === deviceId) {
        const updatedDevice = await deviceAPI.getById(deviceId);
        setSelectedDevice(updatedDevice.data);
      }
    } catch (error) {
      toast.error('Action Failed', { description: error.message });
    }
  };

  const handleAddToWhitelist = async (deviceId) => {
    try {
      await listAPI.addToWhitelist('DEVICE', deviceId, 'Added from device management');
      toast.success('Device added to whitelist');
      fetchDevices();
    } catch (error) {
      toast.error('Failed to whitelist device');
    }
  };

  const handleAddToBlacklist = async (deviceId) => {
    try {
      await listAPI.addToBlacklist('DEVICE', deviceId, 'Added from device management');
      toast.success('Device added to blacklist');
      fetchDevices();
    } catch (error) {
      toast.error('Failed to blacklist device');
    }
  };

  const handleDeleteDevice = async (deviceId) => {
    try {
      await deviceAPI.delete(deviceId);
      toast.success('Device removed');
      setDeleteConfirm(null);
      if (selectedDevice?.device_id === deviceId) {
        setSelectedDevice(null);
      }
      fetchDevices();
    } catch (error) {
      toast.error('Failed to remove device');
    }
  };

  const filteredDevices = devices.filter(device => {
    if (searchQuery) {
      const query = searchQuery.toLowerCase();
      const searchFields = [
        device.vendor,
        device.product,
        device.serial,
        device.device_id,
        device.device_type
      ].join(' ').toLowerCase();
      if (!searchFields.includes(query)) return false;
    }
    return true;
  });

  // Count devices by status
  const statusCounts = {
    total: devices.length,
    active: devices.filter(d => d.status === 'ACTIVE').length,
    monitoring: devices.filter(d => d.status === 'MONITORING').length,
    blocked: devices.filter(d => d.status === 'BLOCKED').length,
    disconnected: devices.filter(d => d.status === 'DISCONNECTED').length,
  };

  return (
    <div className="space-y-6 animate-fade-in" data-testid="devices-page">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
            Device Management
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            {statusCounts.total} total · {statusCounts.active} active · {statusCounts.monitoring} monitoring · {statusCounts.blocked} blocked
          </p>
        </div>
        <Button
          variant="outline"
          className="bg-slate-900/50 border-slate-700"
          onClick={fetchDevices}
          data-testid="refresh-devices-btn"
        >
          <RefreshCw className="w-4 h-4 mr-2" />
          Refresh
        </Button>
      </div>

      {/* Status Cards */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <Card className="glass-card">
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-xs text-slate-500">Total</p>
              <p className="text-2xl font-bold text-white" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                {statusCounts.total}
              </p>
            </div>
            <Usb className="w-8 h-8 text-blue-400/30" />
          </CardContent>
        </Card>
        <Card className="glass-card">
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-xs text-slate-500">Active</p>
              <p className="text-2xl font-bold text-emerald-400" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                {statusCounts.active}
              </p>
            </div>
            <div className="w-3 h-3 rounded-full bg-emerald-400 animate-pulse" />
          </CardContent>
        </Card>
        <Card className="glass-card">
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-xs text-slate-500">Monitoring</p>
              <p className="text-2xl font-bold text-amber-400" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                {statusCounts.monitoring}
              </p>
            </div>
            <Eye className="w-8 h-8 text-amber-400/30" />
          </CardContent>
        </Card>
        <Card className="glass-card">
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-xs text-slate-500">Blocked</p>
              <p className="text-2xl font-bold text-red-400" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                {statusCounts.blocked}
              </p>
            </div>
            <ShieldX className="w-8 h-8 text-red-400/30" />
          </CardContent>
        </Card>
        <Card className="glass-card">
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-xs text-slate-500">Disconnected</p>
              <p className="text-2xl font-bold text-slate-400" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                {statusCounts.disconnected}
              </p>
            </div>
            <HardDrive className="w-8 h-8 text-slate-400/30" />
          </CardContent>
        </Card>
      </div>

      {/* Filters */}
      <Card className="glass-card">
        <CardContent className="p-4">
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex-1 min-w-[200px] max-w-md relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
              <Input
                placeholder="Search devices..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-10 bg-slate-950/50 border-slate-800"
                data-testid="search-devices"
              />
            </div>
            <Select value={filter.status} onValueChange={(v) => setFilter(f => ({ ...f, status: v }))}>
              <SelectTrigger className="w-36 bg-slate-950/50 border-slate-800" data-testid="status-filter">
                <SelectValue placeholder="Status" />
              </SelectTrigger>
              <SelectContent className="bg-slate-900 border-slate-800">
                <SelectItem value="all">All Status</SelectItem>
                <SelectItem value="ACTIVE">Active</SelectItem>
                <SelectItem value="DISCONNECTED">Disconnected</SelectItem>
                <SelectItem value="BLOCKED">Blocked</SelectItem>
                <SelectItem value="MONITORING">Monitoring</SelectItem>
              </SelectContent>
            </Select>
            <Select value={filter.trust} onValueChange={(v) => setFilter(f => ({ ...f, trust: v }))}>
              <SelectTrigger className="w-36 bg-slate-950/50 border-slate-800" data-testid="trust-filter">
                <SelectValue placeholder="Trust Level" />
              </SelectTrigger>
              <SelectContent className="bg-slate-900 border-slate-800">
                <SelectItem value="all">All Trust</SelectItem>
                <SelectItem value="TRUSTED">Trusted</SelectItem>
                <SelectItem value="UNKNOWN">Unknown</SelectItem>
                <SelectItem value="SUSPICIOUS">Suspicious</SelectItem>
                <SelectItem value="BLOCKED">Blocked</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardContent>
      </Card>

      {/* Devices Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
        {loading ? (
          [...Array(6)].map((_, i) => (
            <Skeleton key={i} className="h-48" />
          ))
        ) : filteredDevices.length === 0 ? (
          <div className="col-span-full">
            <Card className="glass-card">
              <CardContent className="p-12 text-center">
                <Usb className="w-16 h-16 mx-auto mb-4 text-slate-600" />
                <p className="text-lg text-slate-400">No devices found</p>
                <p className="text-sm text-slate-500 mt-1">
                  Connect a USB device or use simulation to add devices
                </p>
              </CardContent>
            </Card>
          </div>
        ) : (
          filteredDevices.map((device) => (
            <Card 
              key={device.device_id} 
              className="glass-card cursor-pointer hover:border-blue-500/30 transition-all group"
              onClick={() => handleSelectDevice(device)}
              data-testid={`device-card-${device.device_id}`}
            >
              <CardContent className="p-5">
                <div className="flex items-start justify-between mb-4">
                  <div className="flex items-center gap-3">
                    <div className="device-icon group-hover:scale-110 transition-transform">
                      <Usb className="w-5 h-5 text-blue-400" />
                    </div>
                    <div>
                      <h3 className="font-semibold text-slate-200">
                        {device.vendor} {device.product}
                      </h3>
                      <p className="text-xs text-slate-500 font-mono">
                        {device.device_id}
                      </p>
                    </div>
                  </div>
                  <StatusBadge status={device.status} />
                </div>

                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-sm text-slate-400">Trust Level</span>
                    <TrustBadge level={device.trust_level} />
                  </div>
                  
                  <div className="flex items-center justify-between">
                    <span className="text-sm text-slate-400">Risk Score</span>
                    <RiskBar score={device.average_risk} />
                  </div>

                  <div className="flex items-center justify-between text-sm">
                    <span className="text-slate-400 flex items-center gap-1">
                      <HardDrive className="w-3 h-3" />
                      {device.device_type}
                    </span>
                    <span className="text-slate-400">{device.capacity}</span>
                  </div>

                  <div className="flex items-center justify-between text-sm">
                    <span className="text-slate-400 flex items-center gap-1">
                      <ShieldAlert className="w-3 h-3" />
                      Threats
                    </span>
                    <span className={device.total_threats > 0 ? 'text-red-400' : 'text-emerald-400'}>
                      {device.total_threats}
                    </span>
                  </div>
                </div>

                <div className="flex items-center justify-between mt-4 pt-4 border-t border-slate-800">
                  <div className="flex gap-1">
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-8 w-8 text-emerald-400 hover:text-emerald-300 hover:bg-emerald-500/10"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeviceAction(device.device_id, 'approve');
                      }}
                      title="Approve"
                    >
                      <Check className="w-4 h-4" />
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-8 w-8 text-red-400 hover:text-red-300 hover:bg-red-500/10"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeviceAction(device.device_id, 'block');
                      }}
                      title="Block"
                    >
                      <X className="w-4 h-4" />
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-8 w-8 text-amber-400 hover:text-amber-300 hover:bg-amber-500/10"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeviceAction(device.device_id, 'monitor');
                      }}
                      title="Monitor"
                    >
                      <Eye className="w-4 h-4" />
                    </Button>
                  </div>
                  <div className="text-xs text-slate-500 flex items-center gap-1">
                    <Clock className="w-3 h-3" />
                    {new Date(device.last_seen).toLocaleTimeString()}
                  </div>
                </div>
              </CardContent>
            </Card>
          ))
        )}
      </div>

      {/* Device Detail Dialog */}
      <Dialog open={!!selectedDevice} onOpenChange={() => setSelectedDevice(null)}>
        <DeviceDetailPanel
          device={selectedDevice}
          onClose={() => setSelectedDevice(null)}
          onAction={handleDeviceAction}
          onWhitelist={handleAddToWhitelist}
          onBlacklist={handleAddToBlacklist}
          onDelete={(device) => {
            setSelectedDevice(null);
            setDeleteConfirm(device);
          }}
        />
      </Dialog>

      {/* Delete Confirmation */}
      <AlertDialog open={!!deleteConfirm} onOpenChange={() => setDeleteConfirm(null)}>
        <AlertDialogContent className="bg-slate-900 border-slate-800">
          <AlertDialogHeader>
            <AlertDialogTitle className="text-slate-200">Delete Device</AlertDialogTitle>
            <AlertDialogDescription className="text-slate-400">
              Are you sure you want to remove "{deleteConfirm?.vendor} {deleteConfirm?.product}" from the system? This action cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700">
              Cancel
            </AlertDialogCancel>
            <AlertDialogAction
              className="bg-red-600 hover:bg-red-500"
              onClick={() => handleDeleteDevice(deleteConfirm?.device_id)}
            >
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
};

export default Devices;
