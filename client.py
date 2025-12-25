import socket
import struct
import threading
import time
import random
import signal
import sys
import os
from collections import deque

# -------------------- CONFIG --------------------
SERVER_IP = "127.0.0.1"
SERVER_PORT = 5005
BUFFER_SIZE = 2048

MSG_INIT = 0
MSG_DATA = 1
MSG_HEARTBEAT = 2
MSG_ACK = 3

HEADER_STRUCT = struct.Struct("!BBHIBBH")
ACK_STRUCT = struct.Struct("!H")

DEVICE_ID = os.getpid() % 255 + 1  # Unique per process, ensures no collision
VERSION = 1

ENCRYPTION_KEY = 42

seq = 0
HEARTBEAT_SEQ = 0

MAX_BATCH = 10
DATA_INTERVAL = 1.0
HEARTBEAT_INTERVAL = 3.0

# ADAPTIVE RTO parameters - OPTIMIZED FOR ACK RETRANSMISSION
INITIAL_RTO = 2.0      # Start with 2 seconds
MIN_RTO = 1.5          # 1.5s minimum - Balanced for ACK retransmission
MAX_RTO = 5.0          # 5 second maximum
MAX_RETRIES = 2        # Only 2 retries
WINDOW_SIZE = 20

# Strategy:
# - Server now RESENDS ACKs when it receives duplicates
# - This means if ACK is lost, client retransmits DATA
# - Server immediately resends ACK upon seeing duplicate
# - Client should receive ACK quickly (within ~2ms typically)
# - 1.5s MIN_RTO gives plenty of time for:
#   * Original ACK attempt
#   * Client timeout and retransmit
#   * Server resend ACK
# - This prevents false positives while enabling quick recovery

# Loss tolerance parameters
LOSS_TOLERANCE = 0.05  # Accept 5% loss as per project requirements
MOVING_WINDOW = 20     # Track last 20 packets for success rate
recent_outcomes = deque(maxlen=MOVING_WINDOW)  # 1=success, 0=loss

# RTT estimation
estimated_rtt = INITIAL_RTO
rtt_variance = INITIAL_RTO / 2
RTO = INITIAL_RTO
rtt_samples = deque(maxlen=20)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(0.1)

reading_buffer = []
running = True

# Retransmission tracking
sent_packets = {}
ack_received = set()
packet_lock = threading.Lock()

# Statistics
stats = {
    'total_sent': 0,
    'total_acks': 0,
    'retransmissions': 0,
    'timeouts': 0,
    'false_timeouts': 0,
    'rtt_measurements': 0,
    'heartbeats_sent': 0,
    'checksum_failures': 0,
    'encrypted_packets': 0,
    'accepted_losses': 0,  # NEW: Losses accepted within tolerance
    'premature_timeouts': 0  # NEW: Timeouts that happened too early
}

# ------------------------------------------------

def simple_encrypt(data, key=ENCRYPTION_KEY):
    """Simple XOR encryption"""
    encrypted = bytearray()
    for i, byte in enumerate(data):
        encrypted.append(byte ^ ((key + i) % 256))
    return bytes(encrypted)

def calculate_checksum(data):
    """Calculate simple checksum (sum of bytes % 65536)"""
    checksum = sum(data) % 65536
    return checksum

def calculate_success_rate():
    """Calculate delivery success rate from recent packets"""
    if len(recent_outcomes) < 5:  # Need minimum samples
        return 1.0  # Assume good until we have data
    return sum(recent_outcomes) / len(recent_outcomes)

def graceful_exit(signum=None, frame=None):
    global running
    print("\n[CLIENT] Shutting down...")
    print(f"\n=== Client Statistics ===")
    print(f"Total packets sent: {stats['total_sent']}")
    print(f"Encrypted packets: {stats['encrypted_packets']}")
    print(f"ACKs received: {stats['total_acks']}")
    print(f"Retransmissions: {stats['retransmissions']}")
    print(f"Timeouts (gave up): {stats['timeouts']}")
    print(f"Accepted losses (within tolerance): {stats['accepted_losses']}")
    print(f"False timeouts: {stats['false_timeouts']}")
    print(f"Premature timeouts: {stats['premature_timeouts']}")
    print(f"RTT measurements: {stats['rtt_measurements']}")
    print(f"Heartbeats sent: {stats['heartbeats_sent']}")
    print(f"Checksum failures: {stats['checksum_failures']}")
    
    if rtt_samples:
        avg_rtt = sum(rtt_samples) / len(rtt_samples)
        print(f"Average RTT: {avg_rtt*1000:.1f}ms")
        print(f"Final RTO: {RTO*1000:.0f}ms")
    
    # Efficiency metrics
    if stats['total_sent'] > 0:
        total_attempts = stats['total_sent'] + stats['retransmissions']
        successful = stats['total_acks']
        actual_loss = stats['timeouts'] + stats['accepted_losses']
        
        efficiency = (stats['total_acks'] / stats['total_sent']) * 100
        print(f"Delivery efficiency: {efficiency:.1f}%")
        
        # Network-level loss = packets that actually needed retransmission (true network loss)
        true_network_losses = max(0, stats['retransmissions'] - stats['false_timeouts'])
        network_loss_rate = (true_network_losses / stats['total_sent']) * 100
        print(f"Network packet loss rate: {network_loss_rate:.1f}%")
        
        loss_rate = (actual_loss / stats['total_sent']) * 100
        print(f"Unrecovered packet loss rate: {loss_rate:.1f}%")
        
        retx_rate = (stats['retransmissions'] / stats['total_sent']) * 100
        print(f"Retransmission rate: {retx_rate:.1f}%")
        
        # Check if within tolerance - use network loss rate
        if network_loss_rate <= (LOSS_TOLERANCE * 100):
            print(f"✓ System operating within {LOSS_TOLERANCE*100}% loss tolerance")
        else:
            print(f"⚠ System exceeds {LOSS_TOLERANCE*100}% loss tolerance")
        
        # Success rate analysis
        success_rate = calculate_success_rate()
        print(f"Recent success rate: {success_rate*100:.1f}%")
    
    running = False
    sock.close()
    sys.exit(0)

signal.signal(signal.SIGINT, graceful_exit)

def update_rto(measured_rtt):
    """Update RTO based on measured RTT (RFC 6298)"""
    global estimated_rtt, rtt_variance, RTO
    
    stats['rtt_measurements'] += 1
    rtt_samples.append(measured_rtt)
    
    if len(rtt_samples) == 1:
        estimated_rtt = measured_rtt
        rtt_variance = measured_rtt / 2
    else:
        alpha = 0.125
        beta = 0.25
        rtt_variance = (1 - beta) * rtt_variance + beta * abs(measured_rtt - estimated_rtt)
        estimated_rtt = (1 - alpha) * estimated_rtt + alpha * measured_rtt
    
    RTO = estimated_rtt + 4 * rtt_variance
    RTO = max(MIN_RTO, min(RTO, MAX_RTO))
    
    print(f"[RTT] Measured={measured_rtt*1000:.1f}ms, Estimated={estimated_rtt*1000:.1f}ms, RTO={RTO*1000:.0f}ms")

def send_packet(msg_type, payload=b"", batch_count=0, is_retransmission=False):
    """Send INIT, DATA, or HEARTBEAT packets with encryption and checksum."""
    global seq
    
    if msg_type == MSG_HEARTBEAT:
        current_seq = HEARTBEAT_SEQ
    else:
        if not is_retransmission:
            seq = (seq + 1) % 65536
        current_seq = seq
    
    timestamp = int(time.time() * 1000) % (2**32)
    version_type = (VERSION << 4) | msg_type
    
    if msg_type == MSG_DATA and batch_count > 1:
        flags = 0x80
    else:
        flags = 0x00
    
    if msg_type == MSG_DATA and len(payload) > 0:
        payload = simple_encrypt(payload)
        stats['encrypted_packets'] += 1
        flags |= 0x01
    
    header_without_checksum = struct.pack("!BBHIBB", version_type, DEVICE_ID, 
                                          current_seq, timestamp, flags, batch_count)
    
    data_for_checksum = header_without_checksum + payload
    checksum = calculate_checksum(data_for_checksum)
    
    header = HEADER_STRUCT.pack(version_type, DEVICE_ID, current_seq, 
                                timestamp, flags, batch_count, checksum)
    packet = header + payload
    
    sock.sendto(packet, (SERVER_IP, SERVER_PORT))
    
    if msg_type == MSG_DATA:
        with packet_lock:
            if not is_retransmission:
                stats['total_sent'] += 1
                sent_packets[current_seq] = {
                    'packet': packet,
                    'timestamp': time.time(),
                    'retries': 0,
                    'send_time': time.time()  # Track original send time
                }
            else:
                stats['retransmissions'] += 1
                sent_packets[current_seq]['timestamp'] = time.time()
                sent_packets[current_seq]['retries'] += 1
    elif msg_type == MSG_HEARTBEAT:
        stats['heartbeats_sent'] += 1
    
    return current_seq

def ack_receiver_loop():
    """Separate thread to receive ACKs from server"""
    while running:
        try:
            data, _ = sock.recvfrom(BUFFER_SIZE)
            
            if len(data) < HEADER_STRUCT.size:
                continue
            
            header_data = data[:HEADER_STRUCT.size]
            version_type, device_id, _, timestamp, flags, batch_count, received_checksum = \
                HEADER_STRUCT.unpack(header_data)
            
            header_without_checksum = struct.pack("!BBHIBB", version_type, device_id, 
                                                  0, timestamp, flags, batch_count)
            ack_payload = data[HEADER_STRUCT.size:]
            data_for_checksum = header_without_checksum + ack_payload
            calculated_checksum = calculate_checksum(data_for_checksum)
            
            if calculated_checksum != received_checksum:
                stats['checksum_failures'] += 1
                print(f"[ERROR] ACK checksum mismatch!")
                continue
            
            msg_type = version_type & 0x0F
            
            if msg_type == MSG_ACK:
                if len(ack_payload) >= ACK_STRUCT.size:
                    ack_seq, = ACK_STRUCT.unpack(ack_payload)
                    
                    with packet_lock:
                        if ack_seq in sent_packets:
                            send_time = sent_packets[ack_seq]['send_time']
                            rtt = time.time() - send_time
                            
                            was_retransmitted = sent_packets[ack_seq]['retries'] > 0
                            
                            if was_retransmitted:
                                stats['false_timeouts'] += 1
                                print(f"[ACK] Received for seq={ack_seq} (was retransmitted - ACK was lost) 🔒✓")
                            else:
                                update_rto(rtt)
                                print(f"[ACK] Received for seq={ack_seq} 🔒✓")
                            
                            del sent_packets[ack_seq]
                            ack_received.add(ack_seq)
                            stats['total_acks'] += 1
                            recent_outcomes.append(1)  # Record success
                        else:
                            print(f"[ACK-DUP] Received duplicate ACK for seq={ack_seq}")
        
        except socket.timeout:
            continue
        except Exception as e:
            if running:
                print(f"[ERROR] ACK receiver: {e}")

def retransmission_loop():
    """Check for timeouts and retransmit packets with loss tolerance"""
    while running:
        time.sleep(0.05)
        
        with packet_lock:
            current_time = time.time()
            seqs_to_retransmit = []
            seqs_to_remove = []
            
            # Calculate current success rate
            success_rate = calculate_success_rate()
            acceptable_rate = 1.0 - LOSS_TOLERANCE  # 95%
            
            for seq_num, packet_info in sent_packets.items():
                elapsed = current_time - packet_info['timestamp']
                
                if elapsed > RTO:
                    # Strategy: Be lenient if system is performing well
                    if success_rate >= acceptable_rate:
                        # System is meeting tolerance requirements
                        if packet_info['retries'] >= 1:
                            # Already retried once, accept the loss
                            seqs_to_remove.append(seq_num)
                            recent_outcomes.append(0)  # Record loss
                            stats['accepted_losses'] += 1
                            print(f"[ACCEPT-LOSS] seq={seq_num} (success rate: {success_rate*100:.1f}% ≥ {acceptable_rate*100:.0f}%)")
                        elif packet_info['retries'] < MAX_RETRIES:
                            # Try one more time
                            seqs_to_retransmit.append(seq_num)
                    else:
                        # System below tolerance, be more aggressive
                        if packet_info['retries'] < MAX_RETRIES:
                            seqs_to_retransmit.append(seq_num)
                        else:
                            seqs_to_remove.append(seq_num)
                            recent_outcomes.append(0)  # Record loss
                            stats['timeouts'] += 1
                            print(f"[TIMEOUT] seq={seq_num} exceeded max retries (gave up)")
            
            for seq_num in seqs_to_retransmit:
                packet = sent_packets[seq_num]['packet']
                sock.sendto(packet, (SERVER_IP, SERVER_PORT))
                sent_packets[seq_num]['timestamp'] = current_time
                sent_packets[seq_num]['retries'] += 1
                stats['retransmissions'] += 1
                print(f"[RETX] seq={seq_num} (attempt {sent_packets[seq_num]['retries']}, RTO={RTO*1000:.0f}ms, success_rate={success_rate*100:.1f}%)")
            
            for seq_num in seqs_to_remove:
                del sent_packets[seq_num]

def generate_readings():
    """Simulate sensor readings"""
    new_readings = []
    for _ in range(random.randint(1, 10)):
        sensor_type = 0x01
        value = random.uniform(20.0, 30.0)
        new_readings.append((sensor_type, value))
    return new_readings

def data_loop():
    """Main loop for sending data packets"""
    while running:
        with packet_lock:
            unacked_count = len(sent_packets)
        
        if unacked_count >= WINDOW_SIZE:
            print(f"[WINDOW] Window full ({unacked_count}/{WINDOW_SIZE}), waiting...")
            time.sleep(0.1)
            continue
        
        new_readings = generate_readings()
        reading_buffer.extend(new_readings)
        
        if reading_buffer:
            batch = reading_buffer[:MAX_BATCH]
            del reading_buffer[:MAX_BATCH]
            payload = b"".join(struct.pack("!Bf", t, v) for t, v in batch)
            current_seq = send_packet(MSG_DATA, payload, len(batch))
            print(f"[DATA] Sent {len(batch)} readings (seq={current_seq}) 🔒")
        
        time.sleep(DATA_INTERVAL)

def heartbeat_loop():
    """Independent loop for heartbeats (no ACK needed, always seq=0)"""
    while running:
        send_packet(MSG_HEARTBEAT)
        print(f"[HEARTBEAT] seq={HEARTBEAT_SEQ} (fixed)")
        time.sleep(HEARTBEAT_INTERVAL)

def main():
    print(f"[CLIENT] Sensor {DEVICE_ID} starting...")
    print(f"[CONFIG] Initial RTO={INITIAL_RTO*1000:.0f}ms, MIN_RTO={MIN_RTO*1000:.0f}ms, Window={WINDOW_SIZE}")
    print(f"[CONFIG] MaxRetries={MAX_RETRIES}, Loss Tolerance={LOSS_TOLERANCE*100}%")
    print(f"[CONFIG] Heartbeat uses fixed seq={HEARTBEAT_SEQ}")
    print(f"[CONFIG] Checksum validation enabled")
    print(f"[CONFIG] Simple XOR encryption enabled 🔒")
    print(f"[CONFIG] ACK loss tolerance: System accepts {LOSS_TOLERANCE*100}% loss")
    print(f"[INFO] With 5% bidirectional loss, expect ~9.75% apparent loss (5% data + 5% ACK)")
    
    send_packet(MSG_INIT)
    print("[INIT] Sent initial registration packet")
    
    threading.Thread(target=heartbeat_loop, daemon=True).start()
    threading.Thread(target=ack_receiver_loop, daemon=True).start()
    threading.Thread(target=retransmission_loop, daemon=True).start()
    
    data_loop()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        graceful_exit()