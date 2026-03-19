import { useState, useEffect, useCallback } from 'react';
import { useOutletContext } from 'react-router-dom';
import { 
  Settings as SettingsIcon, 
  Shield,
  Bell,
  Database,
  RefreshCw,
  Save,
  Plus,
  Trash2,
  ShieldCheck,
  ShieldX,
  AlertTriangle,
  Sliders,
  RotateCcw
} from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Slider } from '@/components/ui/slider';
import { Skeleton } from '@/components/ui/skeleton';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Separator } from '@/components/ui/separator';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { settingsAPI, listAPI, simulationAPI } from '@/services/api';
import { toast } from 'sonner';

const DEFAULT_RISK_WEIGHTS = {
  unknown_device: 30,
  suspicious_vendor: 25,
  executable_file: 25,
  hidden_file: 20,
  autorun_inf: 40,
  bulk_operations: 30,
  malware_hash_match: 60,
  double_extension: 25,
  system_folder_access: 20,
  network_connection: 35,
  file_rename_hide: 15,
  script_file: 30,
  encrypted_archive: 20,
  known_threat_history: 45
};

const WEIGHT_LABELS = {
  unknown_device: 'Unknown Device',
  suspicious_vendor: 'Suspicious Vendor',
  executable_file: 'Executable File',
  hidden_file: 'Hidden File',
  autorun_inf: 'Autorun.inf Detection',
  bulk_operations: 'Bulk Operations',
  malware_hash_match: 'Malware Hash Match',
  double_extension: 'Double Extension',
  system_folder_access: 'System Folder Access',
  network_connection: 'Network Connection',
  file_rename_hide: 'File Rename (Hide)',
  script_file: 'Script File',
  encrypted_archive: 'Encrypted Archive',
  known_threat_history: 'Known Threat History'
};

export const Settings = () => {
  const { onRefresh } = useOutletContext();
  
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [settings, setSettings] = useState({});
  const [riskWeights, setRiskWeights] = useState(DEFAULT_RISK_WEIGHTS);
  const [whitelist, setWhitelist] = useState([]);
  const [blacklist, setBlacklist] = useState([]);
  const [addListDialog, setAddListDialog] = useState(null); // 'whitelist' | 'blacklist'
  const [newEntry, setNewEntry] = useState({ targetType: 'DEVICE', value: '', reason: '' });

  const fetchSettings = useCallback(async () => {
    try {
      const [settingsRes, whitelistRes, blacklistRes] = await Promise.all([
        settingsAPI.getAll(),
        listAPI.getWhitelist(),
        listAPI.getBlacklist(),
      ]);

      setSettings(settingsRes.data);
      if (settingsRes.data.risk_weights) {
        setRiskWeights({ ...DEFAULT_RISK_WEIGHTS, ...settingsRes.data.risk_weights });
      }
      setWhitelist(whitelistRes.data.entries || []);
      setBlacklist(blacklistRes.data.entries || []);
    } catch (error) {
      console.error('Failed to fetch settings:', error);
      toast.error('Failed to load settings');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchSettings();
  }, [fetchSettings]);

  const handleSaveSettings = async () => {
    try {
      setSaving(true);
      await settingsAPI.update(settings);
      toast.success('Settings saved');
    } catch (error) {
      toast.error('Failed to save settings');
    } finally {
      setSaving(false);
    }
  };

  const handleSaveRiskWeights = async () => {
    try {
      setSaving(true);
      await settingsAPI.updateRiskWeights(riskWeights);
      toast.success('Risk weights saved');
    } catch (error) {
      toast.error('Failed to save risk weights');
    } finally {
      setSaving(false);
    }
  };

  const handleResetWeights = () => {
    setRiskWeights(DEFAULT_RISK_WEIGHTS);
    toast.info('Risk weights reset to defaults');
  };

  const handleAddToList = async () => {
    try {
      if (!newEntry.value) {
        toast.error('Please enter a value');
        return;
      }

      if (addListDialog === 'whitelist') {
        await listAPI.addToWhitelist(newEntry.targetType, newEntry.value, newEntry.reason);
        toast.success('Added to whitelist');
      } else {
        await listAPI.addToBlacklist(newEntry.targetType, newEntry.value, newEntry.reason);
        toast.success('Added to blacklist');
      }
      
      setAddListDialog(null);
      setNewEntry({ targetType: 'DEVICE', value: '', reason: '' });
      fetchSettings();
    } catch (error) {
      toast.error('Failed to add entry');
    }
  };

  const handleRemoveFromList = async (entryId, listType) => {
    try {
      if (listType === 'whitelist') {
        await listAPI.removeFromWhitelist(entryId);
        toast.success('Removed from whitelist');
      } else {
        await listAPI.removeFromBlacklist(entryId);
        toast.success('Removed from blacklist');
      }
      fetchSettings();
    } catch (error) {
      toast.error('Failed to remove entry');
    }
  };

  const handleSeedData = async () => {
    try {
      setSaving(true);
      await simulationAPI.seedData();
      toast.success('Demo data seeded successfully');
      onRefresh?.();
    } catch (error) {
      toast.error('Failed to seed data');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6 animate-fade-in" data-testid="settings-page">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
            Settings
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Configure system preferences and security policies
          </p>
        </div>
      </div>

      {/* Tabs */}
      <Tabs defaultValue="general" className="space-y-4">
        <TabsList className="bg-slate-900/50 border border-slate-800">
          <TabsTrigger value="general" className="data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400">
            <SettingsIcon className="w-4 h-4 mr-2" />
            General
          </TabsTrigger>
          <TabsTrigger value="risk" className="data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400">
            <Sliders className="w-4 h-4 mr-2" />
            Risk Weights
          </TabsTrigger>
          <TabsTrigger value="lists" className="data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400">
            <Shield className="w-4 h-4 mr-2" />
            Lists
          </TabsTrigger>
          <TabsTrigger value="data" className="data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400">
            <Database className="w-4 h-4 mr-2" />
            Data
          </TabsTrigger>
        </TabsList>

        {/* General Settings */}
        <TabsContent value="general">
          <Card className="glass-card">
            <CardHeader>
              <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                General Settings
              </CardTitle>
              <CardDescription className="text-slate-400">
                Configure general system behavior
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-6">
              {loading ? (
                <div className="space-y-4">
                  {[...Array(4)].map((_, i) => (
                    <Skeleton key={i} className="h-12 w-full" />
                  ))}
                </div>
              ) : (
                <>
                  <div className="flex items-center justify-between">
                    <div className="space-y-0.5">
                      <Label className="text-slate-200">Auto-scan New Devices</Label>
                      <p className="text-sm text-slate-500">Automatically analyze devices when connected</p>
                    </div>
                    <Switch
                      checked={settings.auto_scan !== false}
                      onCheckedChange={(checked) => setSettings(s => ({ ...s, auto_scan: checked }))}
                      data-testid="auto-scan-switch"
                    />
                  </div>
                  
                  <Separator className="bg-slate-800" />
                  
                  <div className="flex items-center justify-between">
                    <div className="space-y-0.5">
                      <Label className="text-slate-200">Real-time Monitoring</Label>
                      <p className="text-sm text-slate-500">Enable live threat detection and alerts</p>
                    </div>
                    <Switch
                      checked={settings.real_time_monitoring !== false}
                      onCheckedChange={(checked) => setSettings(s => ({ ...s, real_time_monitoring: checked }))}
                      data-testid="realtime-switch"
                    />
                  </div>
                  
                  <Separator className="bg-slate-800" />
                  
                  <div className="flex items-center justify-between">
                    <div className="space-y-0.5">
                      <Label className="text-slate-200">Auto-block Critical Threats</Label>
                      <p className="text-sm text-slate-500">Automatically block devices with critical threats</p>
                    </div>
                    <Switch
                      checked={settings.auto_block_critical === true}
                      onCheckedChange={(checked) => setSettings(s => ({ ...s, auto_block_critical: checked }))}
                      data-testid="auto-block-switch"
                    />
                  </div>
                  
                  <Separator className="bg-slate-800" />
                  
                  <div className="space-y-3">
                    <Label className="text-slate-200">History Retention (Days)</Label>
                    <div className="flex items-center gap-4">
                      <Slider
                        value={[settings.store_history_days || 30]}
                        onValueChange={([value]) => setSettings(s => ({ ...s, store_history_days: value }))}
                        min={7}
                        max={90}
                        step={1}
                        className="flex-1"
                        data-testid="history-slider"
                      />
                      <span className="text-lg font-medium text-slate-200 w-12 text-right">
                        {settings.store_history_days || 30}
                      </span>
                    </div>
                  </div>
                  
                  <div className="pt-4">
                    <Button
                      onClick={handleSaveSettings}
                      disabled={saving}
                      className="bg-blue-600 hover:bg-blue-500"
                      data-testid="save-general-btn"
                    >
                      <Save className="w-4 h-4 mr-2" />
                      {saving ? 'Saving...' : 'Save Settings'}
                    </Button>
                  </div>
                </>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Risk Weights */}
        <TabsContent value="risk">
          <Card className="glass-card">
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                  Risk Weight Configuration
                </CardTitle>
                <CardDescription className="text-slate-400">
                  Adjust threat detection sensitivity (0-100)
                </CardDescription>
              </div>
              <Button
                variant="outline"
                className="border-slate-700"
                onClick={handleResetWeights}
                data-testid="reset-weights-btn"
              >
                <RotateCcw className="w-4 h-4 mr-2" />
                Reset to Defaults
              </Button>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {[...Array(8)].map((_, i) => (
                    <Skeleton key={i} className="h-16 w-full" />
                  ))}
                </div>
              ) : (
                <>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                    {Object.entries(WEIGHT_LABELS).map(([key, label]) => (
                      <div key={key} className="space-y-2">
                        <div className="flex items-center justify-between">
                          <Label className="text-slate-300 text-sm">{label}</Label>
                          <span className={`text-sm font-medium ${
                            (riskWeights[key] || 0) >= 50 ? 'text-red-400' :
                            (riskWeights[key] || 0) >= 30 ? 'text-amber-400' : 'text-emerald-400'
                          }`}>
                            {riskWeights[key] || 0}
                          </span>
                        </div>
                        <Slider
                          value={[riskWeights[key] || 0]}
                          onValueChange={([value]) => setRiskWeights(w => ({ ...w, [key]: value }))}
                          min={0}
                          max={100}
                          step={5}
                          className="w-full"
                          data-testid={`weight-${key}`}
                        />
                      </div>
                    ))}
                  </div>
                  
                  <div className="pt-6">
                    <Button
                      onClick={handleSaveRiskWeights}
                      disabled={saving}
                      className="bg-blue-600 hover:bg-blue-500"
                      data-testid="save-weights-btn"
                    >
                      <Save className="w-4 h-4 mr-2" />
                      {saving ? 'Saving...' : 'Save Risk Weights'}
                    </Button>
                  </div>
                </>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Whitelist/Blacklist */}
        <TabsContent value="lists">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Whitelist */}
            <Card className="glass-card">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-5 h-5 text-emerald-400" />
                  <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                    Whitelist
                  </CardTitle>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  className="border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/10"
                  onClick={() => setAddListDialog('whitelist')}
                  data-testid="add-whitelist-btn"
                >
                  <Plus className="w-4 h-4 mr-2" />
                  Add
                </Button>
              </CardHeader>
              <CardContent>
                {loading ? (
                  <div className="space-y-2">
                    {[...Array(3)].map((_, i) => (
                      <Skeleton key={i} className="h-12 w-full" />
                    ))}
                  </div>
                ) : whitelist.length === 0 ? (
                  <div className="text-center py-8 text-slate-500">
                    <ShieldCheck className="w-12 h-12 mx-auto mb-2 opacity-30" />
                    <p className="text-sm">No whitelist entries</p>
                  </div>
                ) : (
                  <div className="space-y-2 max-h-64 overflow-y-auto">
                    {whitelist.map((entry) => (
                      <div
                        key={entry.entry_id}
                        className="flex items-center justify-between p-3 bg-slate-950/30 rounded-lg"
                        data-testid={`whitelist-entry-${entry.entry_id}`}
                      >
                        <div>
                          <div className="flex items-center gap-2">
                            <Badge variant="outline" className="bg-slate-800/50 text-slate-400 border-slate-700 text-xs">
                              {entry.target_type}
                            </Badge>
                            <span className="text-sm text-slate-200 font-mono">{entry.value}</span>
                          </div>
                          {entry.reason && (
                            <p className="text-xs text-slate-500 mt-1">{entry.reason}</p>
                          )}
                        </div>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-8 w-8 text-red-400 hover:text-red-300 hover:bg-red-500/10"
                          onClick={() => handleRemoveFromList(entry.entry_id, 'whitelist')}
                          data-testid={`remove-whitelist-${entry.entry_id}`}
                        >
                          <Trash2 className="w-4 h-4" />
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Blacklist */}
            <Card className="glass-card">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <div className="flex items-center gap-2">
                  <ShieldX className="w-5 h-5 text-red-400" />
                  <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                    Blacklist
                  </CardTitle>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  className="border-red-500/30 text-red-400 hover:bg-red-500/10"
                  onClick={() => setAddListDialog('blacklist')}
                  data-testid="add-blacklist-btn"
                >
                  <Plus className="w-4 h-4 mr-2" />
                  Add
                </Button>
              </CardHeader>
              <CardContent>
                {loading ? (
                  <div className="space-y-2">
                    {[...Array(3)].map((_, i) => (
                      <Skeleton key={i} className="h-12 w-full" />
                    ))}
                  </div>
                ) : blacklist.length === 0 ? (
                  <div className="text-center py-8 text-slate-500">
                    <ShieldX className="w-12 h-12 mx-auto mb-2 opacity-30" />
                    <p className="text-sm">No blacklist entries</p>
                  </div>
                ) : (
                  <div className="space-y-2 max-h-64 overflow-y-auto">
                    {blacklist.map((entry) => (
                      <div
                        key={entry.entry_id}
                        className="flex items-center justify-between p-3 bg-slate-950/30 rounded-lg"
                        data-testid={`blacklist-entry-${entry.entry_id}`}
                      >
                        <div>
                          <div className="flex items-center gap-2">
                            <Badge variant="outline" className="bg-slate-800/50 text-slate-400 border-slate-700 text-xs">
                              {entry.target_type}
                            </Badge>
                            <span className="text-sm text-slate-200 font-mono">{entry.value}</span>
                          </div>
                          {entry.reason && (
                            <p className="text-xs text-slate-500 mt-1">{entry.reason}</p>
                          )}
                        </div>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-8 w-8 text-red-400 hover:text-red-300 hover:bg-red-500/10"
                          onClick={() => handleRemoveFromList(entry.entry_id, 'blacklist')}
                          data-testid={`remove-blacklist-${entry.entry_id}`}
                        >
                          <Trash2 className="w-4 h-4" />
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Data Management */}
        <TabsContent value="data">
          <Card className="glass-card">
            <CardHeader>
              <CardTitle className="text-lg font-semibold text-slate-200" style={{ fontFamily: 'Rajdhani, sans-serif' }}>
                Data Management
              </CardTitle>
              <CardDescription className="text-slate-400">
                Manage system data and demo functionality
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="bg-slate-950/30 rounded-lg p-4">
                <div className="flex items-start gap-4">
                  <div className="w-10 h-10 rounded-lg bg-blue-500/10 flex items-center justify-center">
                    <Database className="w-5 h-5 text-blue-400" />
                  </div>
                  <div className="flex-1">
                    <h4 className="font-medium text-slate-200">Seed Demo Data</h4>
                    <p className="text-sm text-slate-500 mt-1">
                      Populate the database with sample devices, threats, and alerts for demonstration purposes.
                      This will clear existing data.
                    </p>
                    <div className="flex items-center gap-2 mt-3">
                      <Button
                        onClick={handleSeedData}
                        disabled={saving}
                        className="bg-blue-600 hover:bg-blue-500"
                        data-testid="seed-data-btn"
                      >
                        <RefreshCw className="w-4 h-4 mr-2" />
                        {saving ? 'Seeding...' : 'Seed Demo Data'}
                      </Button>
                      <Badge variant="outline" className="bg-amber-500/10 text-amber-400 border-amber-500/30">
                        <AlertTriangle className="w-3 h-3 mr-1" />
                        Clears existing data
                      </Badge>
                    </div>
                  </div>
                </div>
              </div>

              <div className="bg-slate-950/30 rounded-lg p-4">
                <h4 className="font-medium text-slate-200 mb-2">System Information</h4>
                <div className="grid grid-cols-2 gap-4 text-sm">
                  <div>
                    <span className="text-slate-500">Version:</span>
                    <span className="text-slate-300 ml-2">1.0.0</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Database:</span>
                    <span className="text-slate-300 ml-2">MongoDB</span>
                  </div>
                  <div>
                    <span className="text-slate-500">WebSocket:</span>
                    <span className="text-emerald-400 ml-2">Enabled</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Real-time:</span>
                    <span className="text-emerald-400 ml-2">Active</span>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Add to List Dialog */}
      <Dialog open={!!addListDialog} onOpenChange={() => setAddListDialog(null)}>
        <DialogContent className="bg-slate-900 border-slate-800">
          <DialogHeader>
            <DialogTitle className="text-slate-200">
              Add to {addListDialog === 'whitelist' ? 'Whitelist' : 'Blacklist'}
            </DialogTitle>
            <DialogDescription className="text-slate-400">
              Add a new entry to the {addListDialog}
            </DialogDescription>
          </DialogHeader>
          
          <div className="space-y-4 py-4">
            <div className="space-y-2">
              <Label className="text-slate-300">Type</Label>
              <Select
                value={newEntry.targetType}
                onValueChange={(v) => setNewEntry(e => ({ ...e, targetType: v }))}
              >
                <SelectTrigger className="bg-slate-950/50 border-slate-800" data-testid="list-type-select">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-slate-900 border-slate-800">
                  <SelectItem value="DEVICE">Device ID</SelectItem>
                  <SelectItem value="FILE_HASH">File Hash</SelectItem>
                  <SelectItem value="IP">IP Address</SelectItem>
                  <SelectItem value="SIGNATURE">Signature</SelectItem>
                </SelectContent>
              </Select>
            </div>
            
            <div className="space-y-2">
              <Label className="text-slate-300">Value</Label>
              <Input
                value={newEntry.value}
                onChange={(e) => setNewEntry(en => ({ ...en, value: e.target.value }))}
                placeholder={
                  newEntry.targetType === 'DEVICE' ? 'Device ID...' :
                  newEntry.targetType === 'FILE_HASH' ? 'MD5 or SHA256 hash...' :
                  newEntry.targetType === 'IP' ? '192.168.1.1' : 'Signature name...'
                }
                className="bg-slate-950/50 border-slate-800"
                data-testid="list-value-input"
              />
            </div>
            
            <div className="space-y-2">
              <Label className="text-slate-300">Reason (Optional)</Label>
              <Input
                value={newEntry.reason}
                onChange={(e) => setNewEntry(en => ({ ...en, reason: e.target.value }))}
                placeholder="Why is this being added..."
                className="bg-slate-950/50 border-slate-800"
                data-testid="list-reason-input"
              />
            </div>
          </div>

          <DialogFooter>
            <Button
              variant="outline"
              className="border-slate-700"
              onClick={() => setAddListDialog(null)}
            >
              Cancel
            </Button>
            <Button
              onClick={handleAddToList}
              className={addListDialog === 'whitelist' ? 'bg-emerald-600 hover:bg-emerald-500' : 'bg-red-600 hover:bg-red-500'}
              data-testid="confirm-add-list-btn"
            >
              <Plus className="w-4 h-4 mr-2" />
              Add Entry
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
};

export default Settings;
