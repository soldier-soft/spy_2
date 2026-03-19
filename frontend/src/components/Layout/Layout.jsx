import { useState, useEffect, useCallback } from 'react';
import { Outlet, useNavigate } from 'react-router-dom';
import Sidebar from './Sidebar';
import Header from './Header';
import wsService from '@/services/websocket';
import { alertAPI } from '@/services/api';
import { toast } from 'sonner';

export const Layout = () => {
  const [isConnected, setIsConnected] = useState(false);
  const [unreadAlerts, setUnreadAlerts] = useState([]);
  const [refreshTrigger, setRefreshTrigger] = useState(0);
  const navigate = useNavigate();

  // Fetch unread alerts
  const fetchUnreadAlerts = useCallback(async () => {
    try {
      const response = await alertAPI.getUnread();
      setUnreadAlerts(response.data.alerts || []);
    } catch (error) {
      console.error('Failed to fetch alerts:', error);
    }
  }, []);

  // Initialize WebSocket and fetch initial data
  useEffect(() => {
    // Connect WebSocket
    wsService.connect();

    // Listen for connection status
    const unsubConnection = wsService.on('connection', ({ connected }) => {
      setIsConnected(connected);
      if (connected) {
        toast.success('Connected', {
          description: 'Real-time monitoring active',
        });
      }
    });

    // Listen for new alerts
    const unsubAlert = wsService.on('ALERT', (data) => {
      setUnreadAlerts(prev => [data, ...prev]);
      
      // Show toast for new alert
      const toastType = data.priority >= 4 ? 'error' : data.priority >= 3 ? 'warning' : 'info';
      toast[toastType](data.title, {
        description: data.message,
      });
    });

    // Listen for threat detection
    const unsubThreat = wsService.on('THREAT_DETECTED', (data) => {
      toast.error('Threat Detected!', {
        description: `${data.severity}: ${data.message}`,
      });
      setRefreshTrigger(prev => prev + 1);
    });

    // Listen for device events
    const unsubDevice = wsService.on('DEVICE_CONNECTED', (data) => {
      toast.info('Device Connected', {
        description: `${data.name} (${data.device_type})`,
      });
      setRefreshTrigger(prev => prev + 1);
    });

    const unsubDisconnect = wsService.on('DEVICE_DISCONNECTED', (data) => {
      toast.info('Device Disconnected', {
        description: `Device ${data.device_id} removed`,
      });
      setRefreshTrigger(prev => prev + 1);
    });

    // Fetch initial alerts
    fetchUnreadAlerts();

    return () => {
      unsubConnection();
      unsubAlert();
      unsubThreat();
      unsubDevice();
      unsubDisconnect();
      wsService.disconnect();
    };
  }, [fetchUnreadAlerts]);

  const handleAlertClick = (alert) => {
    navigate('/threats');
  };

  const handleRefresh = () => {
    setRefreshTrigger(prev => prev + 1);
    fetchUnreadAlerts();
  };

  return (
    <div className="app-layout">
      <Sidebar unreadAlerts={unreadAlerts.length} />
      <main className="main-content">
        <Header 
          isConnected={isConnected}
          unreadAlerts={unreadAlerts}
          onAlertClick={handleAlertClick}
          onRefresh={handleRefresh}
        />
        <div className="page-content">
          <Outlet context={{ refreshTrigger, onRefresh: handleRefresh }} />
        </div>
      </main>
    </div>
  );
};

export default Layout;
