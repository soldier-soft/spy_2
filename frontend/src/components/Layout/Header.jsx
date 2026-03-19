import { useState } from 'react';
import { Bell, Wifi, WifiOff, Play, Zap, FileText } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { simulationAPI } from '@/services/api';
import { toast } from 'sonner';

export const Header = ({ 
  isConnected, 
  unreadAlerts = [], 
  onAlertClick,
  onRefresh 
}) => {
  const [simulating, setSimulating] = useState(false);

  const handleSimulateDevice = async () => {
    setSimulating(true);
    try {
      await simulationAPI.connectDevice();
      toast.success('Device Connected', {
        description: 'A new device has been simulated',
      });
      onRefresh?.();
    } catch (error) {
      toast.error('Simulation Failed', {
        description: error.message,
      });
    } finally {
      setSimulating(false);
    }
  };

  const handleSimulateThreat = async () => {
    setSimulating(true);
    try {
      await simulationAPI.createThreat();
      toast.warning('Threat Detected', {
        description: 'A simulated threat has been generated',
      });
      onRefresh?.();
    } catch (error) {
      toast.error('Simulation Failed', {
        description: error.message,
      });
    } finally {
      setSimulating(false);
    }
  };

  const handleSimulateActivity = async () => {
    setSimulating(true);
    try {
      await simulationAPI.createActivity();
      toast.info('File Activity', {
        description: 'A file activity has been simulated',
      });
      onRefresh?.();
    } catch (error) {
      toast.error('Simulation Failed', {
        description: error.response?.data?.detail || error.message,
      });
    } finally {
      setSimulating(false);
    }
  };

  const getSeverityColor = (priority) => {
    switch (priority) {
      case 5: return 'text-red-400';
      case 4: return 'text-orange-400';
      case 3: return 'text-amber-400';
      default: return 'text-blue-400';
    }
  };

  return (
    <header className="app-header" data-testid="app-header">
      <div className="flex items-center gap-4">
        <h2 className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
          Threat Prevention Dashboard
        </h2>
        
        {/* Connection Status */}
        <div className="flex items-center gap-2">
          <div className={`connection-indicator ${isConnected ? 'connected' : 'disconnected'}`} />
          {isConnected ? (
            <span className="text-xs text-emerald-400 flex items-center gap-1">
              <Wifi className="w-3 h-3" />
              Real-time
            </span>
          ) : (
            <span className="text-xs text-red-400 flex items-center gap-1">
              <WifiOff className="w-3 h-3" />
              Offline
            </span>
          )}
        </div>
      </div>

      <div className="flex items-center gap-3">
        {/* Simulation Controls */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button 
              variant="outline" 
              size="sm"
              className="bg-slate-800/50 border-slate-700 hover:bg-slate-700"
              disabled={simulating}
              data-testid="simulation-menu"
            >
              <Play className="w-4 h-4 mr-2" />
              Simulate
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="bg-slate-900 border-slate-800">
            <DropdownMenuLabel className="text-slate-400">Demo Actions</DropdownMenuLabel>
            <DropdownMenuSeparator className="bg-slate-800" />
            <DropdownMenuItem 
              onClick={handleSimulateDevice}
              className="text-slate-200 focus:bg-slate-800 cursor-pointer"
              data-testid="simulate-device-btn"
            >
              <Zap className="w-4 h-4 mr-2 text-blue-400" />
              Connect Device
            </DropdownMenuItem>
            <DropdownMenuItem 
              onClick={handleSimulateThreat}
              className="text-slate-200 focus:bg-slate-800 cursor-pointer"
              data-testid="simulate-threat-btn"
            >
              <Zap className="w-4 h-4 mr-2 text-red-400" />
              Trigger Threat
            </DropdownMenuItem>
            <DropdownMenuItem 
              onClick={handleSimulateActivity}
              className="text-slate-200 focus:bg-slate-800 cursor-pointer"
              data-testid="simulate-activity-btn"
            >
              <FileText className="w-4 h-4 mr-2 text-emerald-400" />
              File Activity
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>

        {/* Alerts */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button 
              variant="ghost" 
              size="icon"
              className="relative"
              data-testid="alerts-button"
            >
              <Bell className="w-5 h-5 text-slate-400" />
              {unreadAlerts.length > 0 && (
                <span className="absolute -top-1 -right-1 w-5 h-5 bg-red-500 rounded-full text-xs flex items-center justify-center text-white font-medium">
                  {unreadAlerts.length > 9 ? '9+' : unreadAlerts.length}
                </span>
              )}
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-80 bg-slate-900 border-slate-800">
            <DropdownMenuLabel className="text-slate-400">
              Recent Alerts ({unreadAlerts.length})
            </DropdownMenuLabel>
            <DropdownMenuSeparator className="bg-slate-800" />
            {unreadAlerts.length === 0 ? (
              <div className="p-4 text-center text-slate-500 text-sm">
                No unread alerts
              </div>
            ) : (
              <div className="max-h-64 overflow-y-auto">
                {unreadAlerts.slice(0, 5).map((alert) => (
                  <DropdownMenuItem 
                    key={alert.alert_id}
                    className="flex flex-col items-start p-3 cursor-pointer focus:bg-slate-800"
                    onClick={() => onAlertClick?.(alert)}
                  >
                    <div className="flex items-center gap-2 w-full">
                      <span className={`font-medium ${getSeverityColor(alert.priority)}`}>
                        {alert.title}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500 mt-1 line-clamp-2">
                      {alert.message}
                    </p>
                    <span className="text-xs text-slate-600 mt-1">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </span>
                  </DropdownMenuItem>
                ))}
              </div>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </header>
  );
};

export default Header;
