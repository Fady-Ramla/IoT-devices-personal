#!/bin/bash
cd ~/IoT-devices
/home/fady/.pyenv/shims/ryu-manager traffic_monitor_merged.py topology_monitor.py

echo ""
echo "=========================================="
echo "Ryu has exited. Press Enter to close."
echo "=========================================="
read
