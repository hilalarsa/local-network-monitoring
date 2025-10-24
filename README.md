# Network Monitor Dashboard

A beautiful, real-time network monitoring dashboard for your local network. Monitor all devices, track bandwidth usage, and get insights into your network activity.

![Network Monitor Dashboard](https://img.shields.io/badge/Status-Ready-green) ![Node.js](https://img.shields.io/badge/Node.js-v14%2B-blue) ![License](https://img.shields.io/badge/License-MIT-blue)

## 🚀 Features

### Core Features
- **🔍 Device Discovery**: Automatically scans and discovers all devices on your local network
- **📊 Live Bandwidth Monitoring**: Real-time bandwidth usage tracking for each device
- **📈 Historical Data**: Sparkline graphs showing bandwidth trends over time
- **🏷️ Device Information**: Shows hostname, IP address, MAC address, and vendor information
- **📱 Responsive Design**: Beautiful, modern UI that works on desktop and mobile

### Advanced Features
- **🎯 Network Statistics**: Total device count, active devices, and network-wide bandwidth
- **🔄 Auto-refresh**: Real-time updates with pause/resume functionality
- **📤 Data Export**: Export network data to JSON for analysis
- **🌙 Theme Toggle**: Switch between light and dark themes
- **🚨 Status Indicators**: Visual indicators for device online/offline status
- **🔄 Manual Rescan**: On-demand network scanning

## 📋 Requirements

- **Node.js** (v14 or higher)
- **Linux/macOS** (recommended for best compatibility)
- **Network access** to your local subnet
- **Optional**: `nmap` for enhanced device discovery (install via package manager)

## 🛠️ Installation

1. **Clone or navigate to the project directory**:
   ```bash
   cd network-monitor
   ```

2. **Install dependencies**:
   ```bash
   npm install
   ```

3. **Optional - Install nmap for better device discovery**:
   ```bash
   # Ubuntu/Debian
   sudo apt-get install nmap
   
   # macOS
   brew install nmap
   
   # CentOS/RHEL
   sudo yum install nmap
   ```

## 🚀 Usage

### Basic Usage
```bash
npm start
```

### Development Mode (with auto-restart)
```bash
npm run dev
```

Then open your browser to: **http://localhost:3000**

### For Enhanced Network Monitoring
For more accurate bandwidth monitoring and device discovery, run with elevated privileges:
```bash
sudo npm start
```

## 🌐 How It Works

### Device Discovery
The application uses multiple methods to discover devices:
1. **nmap scanning** (if available) - Most comprehensive
2. **Ping sweep** - Fallback method that works everywhere
3. **ARP table lookup** - Gets MAC addresses for discovered devices

### Bandwidth Monitoring
Currently uses simulated bandwidth data for demonstration. For real bandwidth monitoring, the application can be extended with:
- **tcpdump/pcap** integration for packet capture
- **SNMP** polling for router statistics
- **netstat** analysis for per-process bandwidth

### Vendor Detection
Built-in OUI (Organizationally Unique Identifier) database for common vendors like:
- Apple devices
- Raspberry Pi
- VMware/VirtualBox VMs
- Intel network cards

## 🎨 Features Overview

### Dashboard Sections

1. **Header**: Application title and description
2. **Statistics Cards**: 
   - Total devices found
   - Currently active devices  
   - Total network bandwidth
   - Last update timestamp

3. **Controls Panel**:
   - Connection status indicator
   - Manual network rescan button
   - Data export functionality
   - Auto-refresh toggle

4. **Device Table**:
   - Device status (online/offline)
   - Hostname and IP address
   - MAC address and vendor
   - Current bandwidth usage
   - Bandwidth trend sparkline
   - Total data transferred

## 🔧 Configuration

### Network Settings
The application automatically detects your network interface and subnet. For custom configuration, modify the `getNetworkInfo()` function in `server.js`.

### Scan Intervals
- **Device scan**: Every 30 seconds
- **Bandwidth update**: Every 2 seconds

### Customization
- Modify styles in the `<style>` section of `index.html`
- Adjust scan intervals by changing constants in `server.js`
- Add more vendor OUI mappings in the `getVendorFromMac()` function

## 🔒 Security Notes

- This application is designed for **local network use only**
- When running with `sudo`, ensure you trust the code
- The web interface is accessible to anyone on your network
- No authentication is implemented by default

## 🤝 Contributing

Contributions are welcome! Areas for improvement:
- Real bandwidth monitoring implementation
- Mobile app companion
- Network mapping visualization
- Historical data persistence
- User authentication
- Configuration management

## 📄 License

MIT License - feel free to use this project for personal or commercial purposes.

## 🆘 Troubleshooting

### Common Issues

**"No devices found"**:
- Ensure you're on the same network as target devices
- Try running with `sudo` for better network access
- Install `nmap` for improved device discovery

**"Permission denied" errors**:
- Run with `sudo` if you need packet capture capabilities
- Check that your user has network access permissions

**Bandwidth shows as 0**:
- Current implementation uses simulated data
- For real monitoring, packet capture integration is needed

**Connection issues**:
- Check firewall settings
- Ensure port 3000 is available
- Verify network interface detection

### Getting Help
- Check the browser console for JavaScript errors
- Look at server logs for backend issues
- Ensure all dependencies are properly installed

## 🎯 Future Enhancements

- **Real packet capture** for accurate bandwidth monitoring
- **Historical data storage** with database integration
- **Network topology mapping** with visual graphs
- **Mobile app** for remote monitoring
- **Alerting system** for unusual network activity
- **Configuration web UI** for settings management
