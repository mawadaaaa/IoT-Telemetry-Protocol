#!/bin/bash

# ===============================================
# CONFIGURATION
# ===============================================
IFACE="lo" 
SERVER_SCRIPT="server.py"
CLIENT1_SCRIPT="client.py"
# NOTE: Using a separate variable for the second client script.
# If 'client2.py' is a copy of 'client.py', this is correct.
CLIENT2_SCRIPT="client2.py" 
TEST_DURATION=60 
# New Test Name reflecting the multi-client run
TEST_NAME="Loss_5_Percent_lo_Two_Clients"
SERVER_PORT=5005

# ===============================================
# UTILITY FUNCTIONS
# ===============================================

# Function to ensure netem is removed, runs automatically on exit
cleanup_netem() {
    echo -e "\n--- Cleaning up netem rules on $IFACE ---"
    # Attempt to delete the root qdisc, ignore errors if it doesn't exist
    sudo tc qdisc del dev $IFACE root 2>/dev/null
}
# Trap ensures cleanup_netem runs even if script is interrupted (Ctrl+C)
trap cleanup_netem EXIT

# Function to check if a process is running before killing it
kill_if_running() {
    # Check if process ID $1 is running
    if ps -p $1 > /dev/null; then
        # Send graceful shutdown signal
        kill -SIGINT $1 2>/dev/null
    fi
}

# ===============================================
# EXECUTION
# ===============================================

echo -e "--- Starting $TEST_NAME Test (Interface: $IFACE, Port: $SERVER_PORT) ---"

# Set up logging directory
LOG_DIR="./results/$TEST_NAME/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$LOG_DIR"
PCAP_FILE="$LOG_DIR/${TEST_NAME}_trace.pcap" 

# 1. Start Server in Background (with -u flag for unbuffered output)
echo "Starting server in the background (unbuffered output)..."
python3 -u "$SERVER_SCRIPT" > "$LOG_DIR/server_output.txt" 2>&1 &
SERVER_PID=$!
sleep 1 

# 2. Apply netem Rule (TBF + Loss 5%)
echo "Applying two-stage netem rule on $IFACE: TBF + Loss 5%..."
# Stage 1 (Parent): TBF to shape traffic 
sudo tc qdisc add dev $IFACE root handle 1: tbf rate 1gbit burst 32k latency 1ms
# Stage 2 (Child): Attach netem loss 5% to the parent handle 1:1
sudo tc qdisc add dev $IFACE parent 1:1 netem loss 5%

# 3. Start tcpdump in Background
echo "Starting packet capture..."
if command -v tcpdump &> /dev/null; then
    sudo tcpdump -i $IFACE -s 0 -w $PCAP_FILE udp port $SERVER_PORT & 
    TCPDUMP_PID=$!
    sleep 1 
else
    echo "Warning: tcpdump not found. Skipping packet capture."
    TCPDUMP_PID=0
fi

# 4. Start Clients (CRITICAL CHANGE)
echo "Starting client 1 ($CLIENT1_SCRIPT)..."
python3 "$CLIENT1_SCRIPT" > "$LOG_DIR/client1_output.txt" 2>&1 &
CLIENT1_PID=$!

echo "Starting client 2 ($CLIENT2_SCRIPT)..."
python3 "$CLIENT2_SCRIPT" > "$LOG_DIR/client2_output.txt" 2>&1 &
CLIENT2_PID=$!

# 5. Wait for Test Duration
echo "Running test for $TEST_DURATION seconds..."
sleep $TEST_DURATION

# 6. Stop Processes Gracefully
echo -e "\nStopping processes gracefully..."
kill_if_running $CLIENT1_PID
kill_if_running $CLIENT2_PID
kill_if_running $SERVER_PID
wait $SERVER_PID $CLIENT1_PID $CLIENT2_PID 2>/dev/null 

# 7. Stop tcpdump
if [ $TCPDUMP_PID -ne 0 ]; then
    echo "Stopping packet capture..."
    sudo kill $TCPDUMP_PID
    ait $TCPDUMP_PID 2>/dev/null 
fi

# 8. Final Log Management (Updated for two clients)
LOG_FILENAME="server_log.csv"
if [ -f "$LOG_FILENAME" ]; then
    mv "$LOG_FILENAME" "$LOG_DIR/server_log_$TEST_NAME.csv"
    echo "Server log saved to: $LOG_DIR/server_log_$TEST_NAME.csv"
else
    echo "ERROR: $LOG_FILENAME was not created or found. Check server_output.txt for errors."
fi

echo -e "\n=============================================="
echo "TEST FINISHED. Review logs in: $LOG_DIR"
echo "=============================================="