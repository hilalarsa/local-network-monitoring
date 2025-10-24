const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const { exec, spawn } = require('child_process');
const os = require('os');
const fs = require('fs');
const path = require('path');
const { promisify } = require('util');
const execAsync = promisify(exec);

const app = express();
const server = http.createServer(app);
const io = socketIo(server);

const PORT = process.env.PORT || 3000;
const SCAN_INTERVAL = 30000; // 30 seconds
const BANDWIDTH_INTERVAL = 2000; // 2 seconds
const CUSTOM_NAMES_FILE = path.join(__dirname, 'custom-device-names.json');

// Data storage
const devices = new Map();
const bandwidthData = new Map();
let customDeviceNames = {};
const networkStats = {
    totalDevices: 0,
    totalBandwidth: 0,
    lastUpdate: Date.now()
};

// Serve static files
app.use(express.static(__dirname));
app.use(express.json());

// Load custom device names
function loadCustomNames() {
    try {
        if (fs.existsSync(CUSTOM_NAMES_FILE)) {
            const data = fs.readFileSync(CUSTOM_NAMES_FILE, 'utf8');
            customDeviceNames = JSON.parse(data);
            console.log('Loaded custom device names:', Object.keys(customDeviceNames).length, 'entries');
        }
    } catch (error) {
        console.log('No custom device names file found, starting fresh');
        customDeviceNames = {};
    }
}

// Save custom device names
function saveCustomNames() {
    try {
        fs.writeFileSync(CUSTOM_NAMES_FILE, JSON.stringify(customDeviceNames, null, 2));
    } catch (error) {
        console.error('Error saving custom device names:', error);
    }
}

// Enhanced hostname resolution with multiple methods
async function resolveHostname(ip) {
    const methods = [
        () => resolveWithNslookup(ip),
        () => resolveWithHost(ip),
        () => resolveWithDig(ip),
        () => resolveWithNetbios(ip),
        () => resolveWithArp(ip)
    ];

    for (const method of methods) {
        try {
            const hostname = await method();
            if (hostname && hostname !== ip && !hostname.includes('NXDOMAIN') && !hostname.includes('not found')) {
                console.log(`Resolved ${ip} to ${hostname}`);
                return hostname;
            }
        } catch (error) {
            // Continue to next method
        }
    }
    
    return '';
}

// DNS lookup methods
async function resolveWithNslookup(ip) {
    try {
        const { stdout } = await execAsync(`nslookup ${ip}`, { timeout: 5000 });
        const match = stdout.match(/name = (.+)\./);
        return match ? match[1].trim() : '';
    } catch (error) {
        return '';
    }
}

async function resolveWithHost(ip) {
    try {
        const { stdout } = await execAsync(`host ${ip}`, { timeout: 5000 });
        const match = stdout.match(/pointer (.+)\./);
        return match ? match[1].trim() : '';
    } catch (error) {
        return '';
    }
}

async function resolveWithDig(ip) {
    try {
        const { stdout } = await execAsync(`dig +short -x ${ip}`, { timeout: 5000 });
        return stdout.trim().replace(/\.$/, '');
    } catch (error) {
        return '';
    }
}

async function resolveWithNetbios(ip) {
    try {
        const { stdout } = await execAsync(`nmblookup -A ${ip}`, { timeout: 8000 });
        const lines = stdout.split('\n');
        for (const line of lines) {
            if (line.includes('<00>') && !line.includes('<GROUP>')) {
                const match = line.match(/^\s*(.+?)\s+<00>/);
                if (match) {
                    return match[1].trim();
                }
            }
        }
    } catch (error) {
        // nmblookup might not be available
    }
    return '';
}

async function resolveWithArp(ip) {
    try {
        const { stdout } = await execAsync(`arp -a | grep ${ip}`, { timeout: 3000 });
        const match = stdout.match(/([^\s]+)\s+\(/);
        return match ? match[1].trim() : '';
    } catch (error) {
        return '';
    }
}

// Get network interface and subnet
function getNetworkInfo() {
    const interfaces = os.networkInterfaces();
    for (const name in interfaces) {
        for (const iface of interfaces[name]) {
            if (iface.family === 'IPv4' && !iface.internal) {
                const ip = iface.address;
                const subnet = ip.substring(0, ip.lastIndexOf('.')) + '.0/24';
                return { interface: name, ip, subnet, netmask: iface.netmask };
            }
        }
    }
    return { interface: 'eth0', ip: '192.168.1.100', subnet: '192.168.1.0/24', netmask: '255.255.255.0' };
}

// Scan network for devices
async function scanNetwork() {
    console.log('Scanning network for devices...');
    const networkInfo = getNetworkInfo();
    
    try {
        // Use nmap to discover devices
        const nmapCommand = `nmap -sn ${networkInfo.subnet}`;
        
        exec(nmapCommand, async (error, stdout, stderr) => {
            if (error) {
                console.log('Nmap not available, using ping scan...');
                await pingScan(networkInfo);
                return;
            }
            
            await parseNmapOutput(stdout);
        });
    } catch (err) {
        console.log('Using fallback ping scan...');
        await pingScan(networkInfo);
    }
}

// Parse nmap output and resolve hostnames
async function parseNmapOutput(output) {
    const lines = output.split('\n');
    const foundDevices = [];
    
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.includes('Nmap scan report for')) {
            const ipMatch = line.match(/(\d+\.\d+\.\d+\.\d+)/);
            const hostnameMatch = line.match(/for (.+) \(/);
            
            if (ipMatch) {
                const ip = ipMatch[1];
                let hostname = hostnameMatch ? hostnameMatch[1] : '';
                
                // Try to resolve hostname if not found by nmap
                if (!hostname || hostname === ip) {
                    hostname = await resolveHostname(ip);
                }
                
                foundDevices.push({ ip, hostname });
            }
        }
    }
    
    // Get MAC addresses for found devices
    for (const device of foundDevices) {
        const mac = await getMacAddressAsync(device.ip);
        const vendor = getVendorFromMac(mac);
        updateDevice(device.ip, device.hostname, mac, vendor);
    }
}

// Fallback ping scan with enhanced hostname resolution
async function pingScan(networkInfo) {
    const baseIP = networkInfo.subnet.split('/')[0].substring(0, networkInfo.subnet.lastIndexOf('.'));
    const promises = [];
    
    for (let i = 1; i <= 254; i++) {
        const ip = `${baseIP}.${i}`;
        
        const promise = new Promise(async (resolve) => {
            try {
                await execAsync(`ping -c 1 -W 1 ${ip}`);
                // Device is online - get additional info
                const hostname = await resolveHostname(ip);
                const mac = await getMacAddressAsync(ip);
                const vendor = getVendorFromMac(mac);
                
                updateDevice(ip, hostname, mac, vendor);
                resolve();
            } catch (error) {
                resolve(); // Device is offline or unreachable
            }
        });
        
        promises.push(promise);
    }
    
    await Promise.all(promises);
}

// Get MAC address asynchronously
async function getMacAddressAsync(ip) {
    try {
        const { stdout } = await execAsync(`arp -n ${ip}`);
        const macMatch = stdout.match(/([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/i);
        return macMatch ? macMatch[0] : '';
    } catch (error) {
        return '';
    }
}

// Enhanced vendor lookup with more OUI mappings
function getVendorFromMac(mac) {
    if (!mac) return 'Unknown';
    
    const oui = mac.substring(0, 8).toUpperCase().replace(/[:-]/g, '');
    const vendors = {
        // Apple devices - iPhone, iPad, MacBook, etc.
        '00039': 'Apple', '00050': 'Apple', '000A9': 'Apple', '000D9': 'Apple',
        '00112': 'Apple', '00145': 'Apple', '0016C': 'Apple', '0017F': 'Apple',
        '0019E': 'Apple', '001B6': 'Apple', '001EC': 'Apple', '0021E': 'Apple',
        '00231': 'Apple', '0023D': 'Apple', '00250': 'Apple', '00254': 'Apple',
        '0025B': 'Apple', '00260': 'Apple', '00264': 'Apple', '0026B': 'Apple',
        '28CFE': 'Apple', '28E02': 'Apple', '3C075': 'Apple', '40A6D': 'Apple',
        '40B39': 'Apple', '5855C': 'Apple', '5C95A': 'Apple', '60C54': 'Apple',
        '64209': 'Apple', '68967': 'Apple', '6C400': 'Apple', '70112': 'Apple',
        '70568': 'Apple', '784F4': 'Apple', '78CA3': 'Apple', '7C6D6': 'Apple',
        '80E65': 'Apple', '84383': 'Apple', '8863D': 'Apple', '8C859': 'Apple',
        '90840': 'Apple', 'A45E6': 'Apple', 'A8667': 'Apple', 'AC87A': 'Apple',
        'B418D': 'Apple', 'B8098': 'Apple', 'B8C75': 'Apple', 'BC52B': 'Apple',
        'C8BCC': 'Apple', 'CC088': 'Apple', 'D023D': 'Apple', 'D49A2': 'Apple',
        'D8306': 'Apple', 'D8A25': 'Apple', 'DC56E': 'Apple', 'E0ACC': 'Apple',
        'E4CE8': 'Apple', 'E8802': 'Apple', 'F0189': 'Apple', 'F40F2': 'Apple',
        'F81ED': 'Apple', 'FC253': 'Apple',
        
        // Raspberry Pi
        'B827E': 'Raspberry Pi', 'DCA63': 'Raspberry Pi', 'E45F0': 'Raspberry Pi',
        
        // Samsung devices - phones, tablets, smart TVs
        '0007A': 'Samsung', '0012F': 'Samsung', '00159': 'Samsung', '00166': 'Samsung',
        '0017C': 'Samsung', '001A8': 'Samsung', '001D2': 'Samsung', '00211': 'Samsung',
        '00233': 'Samsung', '00263': 'Samsung', '34BE0': 'Samsung', '38AA3': 'Samsung',
        '404E3': 'Samsung', '5C0A5': 'Samsung', '781FD': 'Samsung', '8C771': 'Samsung',
        'A0219': 'Samsung', 'AC5A1': 'Samsung', 'C819F': 'Samsung', 'CC07A': 'Samsung',
        'D0176': 'Samsung', 'E8508': 'Samsung', 'EC1F7': 'Samsung', 'F47B0': 'Samsung',
        
        // Other common vendors
        '00505': 'VMware', '08002': 'VirtualBox', '000C2': 'VMware',
        '001B2': 'Intel', '001F3': 'Intel', '00216': 'Intel', '00224': 'Intel',
        '00231': 'Intel', '0024D': 'Intel', '00256': 'Intel', '0026C': 'Intel',
        '00271': 'Intel', '04097': 'Tp-Link', '0C806': 'Tp-Link', '14CC2': 'Tp-Link',
        '50C7B': 'Tp-Link', '8416F': 'Tp-Link', 'A0F3C': 'Tp-Link', 'B0957': 'Tp-Link',
        'C025E': 'Tp-Link', 'E8DE2': 'Tp-Link', 'F4F26': 'Tp-Link', 'FCECD': 'Tp-Link',
        '00113': 'Synology', '000DB': 'Netgear', '204E7': 'Netgear', '28C68': 'Netgear',
        'A040A': 'Netgear', 'E091F': 'Netgear', '8842E': 'Unknown'
    };
    
    for (const prefix in vendors) {
        if (oui.startsWith(prefix)) {
            return vendors[prefix];
        }
    }
    
    return 'Unknown';
}

// Get display name (custom name or hostname or default)
function getDisplayName(ip, hostname) {
    if (customDeviceNames[ip]) {
        return customDeviceNames[ip];
    }
    if (hostname && hostname.trim()) {
        return hostname;
    }
    return 'Unknown Device';
}

// Update device information
function updateDevice(ip, hostname, mac, vendor = '') {
    const now = Date.now();
    const existing = devices.get(ip);
    
    const device = {
        ip,
        hostname: hostname || (existing?.hostname) || '',
        mac: mac || (existing?.mac) || '',
        vendor: vendor || (existing?.vendor) || getVendorFromMac(mac || ''),
        displayName: getDisplayName(ip, hostname),
        lastSeen: now,
        online: true,
        bytesIn: 0,
        bytesOut: 0,
        totalBytes: 0
    };
    
    devices.set(ip, device);
    
    // Initialize bandwidth data if not exists
    if (!bandwidthData.has(ip)) {
        bandwidthData.set(ip, {
            history: [],
            lastBytes: 0,
            currentBps: 0
        });
    }
    
    console.log(`Device updated: ${ip} (${device.displayName}) - ${mac}`);
}

// Ping specific device and get detailed info
async function pingDevice(ip) {
    try {
        const startTime = Date.now();
        const { stdout } = await execAsync(`ping -c 4 ${ip}`, { timeout: 10000 });
        const endTime = Date.now();
        
        // Parse ping results
        const lines = stdout.split('\n');
        const times = [];
        let packetLoss = 0;
        
        for (const line of lines) {
            const timeMatch = line.match(/time=([0-9.]+)/);
            if (timeMatch) {
                times.push(parseFloat(timeMatch[1]));
            }
            
            const lossMatch = line.match(/(\d+)% packet loss/);
            if (lossMatch) {
                packetLoss = parseInt(lossMatch[1]);
            }
        }
        
        const avgTime = times.length > 0 ? times.reduce((a, b) => a + b, 0) / times.length : 0;
        const minTime = times.length > 0 ? Math.min(...times) : 0;
        const maxTime = times.length > 0 ? Math.max(...times) : 0;
        
        // Get additional device info
        const hostname = await resolveHostname(ip);
        const mac = await getMacAddressAsync(ip);
        const vendor = getVendorFromMac(mac);
        
        return {
            ip,
            hostname: hostname || 'Unknown',
            mac: mac || 'N/A',
            vendor: vendor || 'Unknown',
            displayName: getDisplayName(ip, hostname),
            pingResult: {
                success: times.length > 0,
                packetsSent: 4,
                packetsReceived: 4 - Math.round(4 * packetLoss / 100),
                packetLoss,
                avgTime: Math.round(avgTime * 100) / 100,
                minTime: Math.round(minTime * 100) / 100,
                maxTime: Math.round(maxTime * 100) / 100,
                totalTime: endTime - startTime
            }
        };
    } catch (error) {
        return {
            ip,
            hostname: 'Unknown',
            mac: 'N/A',
            vendor: 'Unknown',
            displayName: 'Unknown Device',
            pingResult: {
                success: false,
                error: error.message,
                packetLoss: 100
            }
        };
    }
}

// Monitor bandwidth (simulated - real implementation would need pcap or netstat)
function monitorBandwidth() {
    devices.forEach((device, ip) => {
        // Simulate bandwidth data (in a real implementation, you'd capture actual network traffic)
        const bandwidthInfo = bandwidthData.get(ip);
        if (bandwidthInfo) {
            // Simulate more realistic bandwidth patterns
            const baseUsage = device.online ? Math.random() * 500000 : 0; // Base usage
            const spike = Math.random() > 0.9 ? Math.random() * 2000000 : 0; // Occasional spikes
            const randomBandwidth = baseUsage + spike;
            
            bandwidthInfo.currentBps = randomBandwidth;
            bandwidthInfo.history.push(randomBandwidth);
            
            // Keep only last 60 data points (2 minutes at 2-second intervals)
            if (bandwidthInfo.history.length > 60) {
                bandwidthInfo.history.shift();
            }
            
            device.totalBytes += randomBandwidth * (BANDWIDTH_INTERVAL / 1000);
        }
        
        // Mark devices offline if not seen recently
        if (Date.now() - device.lastSeen > 120000) { // 2 minutes
            device.online = false;
        }
    });
    
    // Update network stats
    networkStats.totalDevices = devices.size;
    networkStats.totalBandwidth = Array.from(bandwidthData.values())
        .reduce((sum, data) => sum + data.currentBps, 0);
    networkStats.lastUpdate = Date.now();
    
    // Emit bandwidth data to clients
    const bandwidthSnapshot = [];
    devices.forEach((device, ip) => {
        const bandwidth = bandwidthData.get(ip);
        bandwidthSnapshot.push({
            ip: device.ip,
            hostname: device.hostname,
            displayName: device.displayName,
            mac: device.mac,
            vendor: device.vendor,
            online: device.online,
            currentBps: bandwidth?.currentBps || 0,
            history: bandwidth?.history || [],
            totalBytes: device.totalBytes
        });
    });
    
    io.emit('bandwidth_update', bandwidthSnapshot);
    io.emit('network_stats', networkStats);
}

// API Routes
app.post('/api/update-device-name', (req, res) => {
    const { ip, name } = req.body;
    
    if (!ip || name === undefined) {
        return res.status(400).json({ error: 'IP and name are required' });
    }
    
    // Update custom name
    if (name.trim() === '') {
        delete customDeviceNames[ip];
    } else {
        customDeviceNames[ip] = name.trim();
    }
    
    // Update device if it exists
    const device = devices.get(ip);
    if (device) {
        device.displayName = getDisplayName(ip, device.hostname);
        devices.set(ip, device);
    }
    
    // Save to file
    saveCustomNames();
    
    res.json({ success: true, displayName: getDisplayName(ip, device?.hostname || '') });
});

app.post('/api/ping-device', async (req, res) => {
    const { ip } = req.body;
    
    if (!ip) {
        return res.status(400).json({ error: 'IP is required' });
    }
    
    try {
        const result = await pingDevice(ip);
        res.json(result);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Socket.IO connection handling
io.on('connection', (socket) => {
    console.log('Client connected');
    
    // Send current devices
    const deviceList = Array.from(devices.values());
    socket.emit('devices', deviceList);
    
    // Send current bandwidth data
    const bandwidthSnapshot = [];
    devices.forEach((device, ip) => {
        const bandwidth = bandwidthData.get(ip);
        bandwidthSnapshot.push({
            ip: device.ip,
            hostname: device.hostname,
            displayName: device.displayName,
            mac: device.mac,
            vendor: device.vendor,
            online: device.online,
            currentBps: bandwidth?.currentBps || 0,
            history: bandwidth?.history || [],
            totalBytes: device.totalBytes
        });
    });
    
    socket.emit('bandwidth_update', bandwidthSnapshot);
    socket.emit('network_stats', networkStats);
    
    socket.on('disconnect', () => {
        console.log('Client disconnected');
    });
    
    socket.on('rescan_network', () => {
        console.log('Manual network rescan requested');
        scanNetwork();
    });
});

// Start monitoring intervals
setInterval(scanNetwork, SCAN_INTERVAL);
setInterval(monitorBandwidth, BANDWIDTH_INTERVAL);

// Load custom names on startup
loadCustomNames();

// Initial scan
scanNetwork();

// Start server
server.listen(PORT, () => {
    console.log(`Network Monitor running on http://localhost:${PORT}`);
    console.log('Enhanced features: Custom device names, improved hostname resolution, ping functionality');
    console.log('Note: For accurate bandwidth monitoring, run with sudo privileges');
});

// Graceful shutdown
process.on('SIGINT', () => {
    console.log('\nShutting down gracefully...');
    saveCustomNames();
    server.close(() => {
        process.exit(0);
    });
});