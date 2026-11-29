#!/bin/bash
cd ~/IoT-devices
/home/fady/.pyenv/shims/ryu-manager --verbose traffic_monitor_merged.py topology_monitor.py

echo ""
echo "=========================================="
echo "Ryu (Debug) has exited. Press Enter to close."
echo "=========================================="
read
