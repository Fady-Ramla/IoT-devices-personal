#!/bin/bash

# تعريف دالة التنظيف
cleanup() {
    echo "Running: sudo mn -c"
    sudo mn -c
    echo "Mininet cleanup completed."
}

# استدعاء الدالة عند الخروج من السكربت
trap cleanup EXIT

# تشغيل Mininet
cd ~/IoT-devices/mininet
sudo python3 Real_network_topology.py
