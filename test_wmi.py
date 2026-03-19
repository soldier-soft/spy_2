import wmi
c = wmi.WMI()
for drive in c.Win32_DiskDrive():
    if 'USB' in drive.InterfaceType or 'Removable' in str(drive.MediaType):
        print("Drive:", drive.DeviceID, drive.Caption)
        for partition in drive.associators("Win32_DiskDriveToDiskPartition"):
            for logical_disk in partition.associators("Win32_LogicalDiskToPartition"):
                print(" -> Mount Point:", logical_disk.DeviceID)
