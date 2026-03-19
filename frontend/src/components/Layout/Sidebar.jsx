import { NavLink } from 'react-router-dom';
import { 
  LayoutDashboard, 
  ShieldAlert, 
  Usb, 
  BarChart3, 
  Settings,
  Activity
} from 'lucide-react';

const navItems = [
  { path: '/', icon: LayoutDashboard, label: 'Dashboard' },
  { path: '/threats', icon: ShieldAlert, label: 'Threats & Alerts' },
  { path: '/devices', icon: Usb, label: 'Devices' },
  { path: '/analytics', icon: BarChart3, label: 'Analytics' },
  { path: '/settings', icon: Settings, label: 'Settings' },
];

export const Sidebar = ({ unreadAlerts = 0 }) => {
  return (
    <aside className="sidebar" data-testid="sidebar">
      {/* Logo Section */}
      <div className="sidebar-logo">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-gradient-to-br from-blue-500 to-cyan-500 flex items-center justify-center">
            <ShieldAlert className="w-6 h-6 text-white" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white tracking-tight" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
              spyUSB
            </h1>
            <p className="text-xs text-slate-500">Threat Prevention</p>
          </div>
        </div>
      </div>

      {/* Navigation */}
      <nav className="sidebar-nav">
        <div className="space-y-1">
          {navItems.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.path === '/'}
              className={({ isActive }) =>
                `nav-item ${isActive ? 'active' : ''}`
              }
              data-testid={`nav-${item.label.toLowerCase().replace(/\s+/g, '-')}`}
            >
              <item.icon className="w-5 h-5" />
              <span className="flex-1">{item.label}</span>
              {item.label === 'Threats & Alerts' && unreadAlerts > 0 && (
                <span className="alert-badge">{unreadAlerts}</span>
              )}
            </NavLink>
          ))}
        </div>
      </nav>

      {/* Footer */}
      <div className="sidebar-footer">
        <div className="flex items-center gap-2 text-xs text-slate-500">
          <Activity className="w-4 h-4 text-emerald-400" />
          <span>System Active</span>
        </div>
        <p className="text-xs text-slate-600 mt-2">v1.0.0 · Real-time Protection</p>
      </div>
    </aside>
  );
};

export default Sidebar;
