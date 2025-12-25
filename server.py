import socket
import struct
import time
import csv
import signal
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

# -------------------- CONFIG --------------------
SERVER_IP = "127.0.0.1"
SERVER_PORT = 5005
BUFFER_SIZE = 2048
MAX_WORKERS = 10  # Maximum number of concurrent packet handlers

MSG_INIT = 0
MSG_DATA = 1
MSG_HEARTBEAT = 2
MSG_ACK = 3

HEADER_STRUCT = struct.Struct("!BBHIBBH")
ACK_STRUCT = struct.Struct("!H")

HEARTBEAT_TIMEOUT = 10.0
ENCRYPTION_KEY = 42

# Track per-device state
devices = {}
devices_lock = threading.Lock()

# Statistics
stats = {
    'total_received': 0,
    'data_packets': 0,
    'heartbeats': 0,
    'duplicates': 0,
    'heartbeat_duplicates': 0,
    'gaps_detected': 0,
    'acks_sent': 0,
    'acks_resent': 0,
    'checksum_successes': 0,
    'checksum_failures': 0,
    'decrypted_packets': 0,
    'decryption_failures': 0
}
stats_lock = threading.Lock()

csv_log = []
csv_log_lock = threading.Lock()
running = True

# ------------------------------------------------

def simple_decrypt(data, key=ENCRYPTION_KEY):
    decrypted = bytearray()
    for i, byte in enumerate(data):
        decrypted.append(byte ^ ((key + i) % 256))
    return bytes(decrypted)

def calculate_checksum(data):
    return sum(data) % 65536

def send_ack(sock, addr, seq_num, device_id):
    version_type = (1 << 4) | MSG_ACK
    timestamp = int(time.time() * 1000) % (2**32)
    flags = 0x00
    batch_count = 0
    
    ack_payload = ACK_STRUCT.pack(seq_num)
    
    header_without_checksum = struct.pack("!BBHIBB", version_type, device_id,
                                          0, timestamp, flags, batch_count)
    
    data_for_checksum = header_without_checksum + ack_payload
    checksum = calculate_checksum(data_for_checksum)
    
    header = HEADER_STRUCT.pack(version_type, device_id, 0,
                                timestamp, flags, batch_count, checksum)
    packet = header + ack_payload
    
    sock.sendto(packet, addr)

def graceful_exit(signum=None, frame=None):
    global running
    print("\n[SERVER] Shutting down...")
    
    with stats_lock:
        print(f"\n=== Server Statistics ===")
        print(f"Total packets received: {stats['total_received']}")
        with csv_log_lock:
            print(f"Unique data packets: {len([log for log in csv_log if log['msg_type'] == 'DATA' and log['duplicate'] == 0])}")
        print(f"Data packets (including duplicates): {stats['data_packets']}")
        print(f"Heartbeats received: {stats['heartbeats']}")
        print(f"Data duplicates: {stats['duplicates']}")
        print(f"Heartbeat duplicates (should be 0 now): {stats['heartbeat_duplicates']}")
        print(f"Gaps detected: {stats['gaps_detected']}")
        print(f"ACKs sent: {stats['acks_sent']}")
        print(f"ACKs resent (due to ACK loss): {stats['acks_resent']}")
        print(f"Checksum successes: {stats['checksum_successes']}")
        print(f"Checksum failures: {stats['checksum_failures']}")
        print(f"Decrypted packets: {stats['decrypted_packets']}")
        print(f"Decryption failures: {stats['decryption_failures']}")
        
        with devices_lock:
            online = sum(1 for d in devices.values() if d['status'] == 'online')
            offline = len(devices) - online
        print(f"Final client status: {online} online, {offline} offline")
        
        if stats['data_packets'] > 0:
            dup_rate = (stats['duplicates'] / stats['data_packets']) * 100
            print(f"Duplicate rate: {dup_rate:.2f}%")
        
        if stats['total_received'] > 0:
            checksum_rate = (stats['checksum_successes'] / stats['total_received']) * 100
            print(f"Checksum success rate: {checksum_rate:.1f}%")
        
        if stats['decrypted_packets'] > 0:
            decrypt_rate = (stats['decrypted_packets'] / (stats['decrypted_packets'] + stats['decryption_failures'])) * 100
            print(f"Decryption success rate: {decrypt_rate:.1f}%")
        
        if stats['gaps_detected'] == 0:
            print("✓ No sequence gaps detected - all unique packets received in order")
    
    write_csv_log()
    create_sorted_csv()
    
    running = False
    sys.exit(0)

signal.signal(signal.SIGINT, graceful_exit)

def write_csv_log():
    with csv_log_lock:
        with open('server_log.csv', 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=[
                'device_id', 'seq', 'timestamp', 'arrival_time', 'msg_type',
                'duplicate', 'gap', 'checksum_valid', 'encrypted', 'values'
            ])
            writer.writeheader()
            writer.writerows(csv_log)

def create_sorted_csv():
    with csv_log_lock:
        sorted_log = sorted(csv_log, key=lambda x: x['arrival_time'])
        
        with open('server_log_sorted.csv', 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=[
                'device_id', 'seq', 'timestamp', 'arrival_time', 'msg_type',
                'duplicate', 'gap', 'checksum_valid', 'encrypted', 'values'
            ])
            writer.writeheader()
            writer.writerows(sorted_log)
        
        print(f"[SORT] Created server_log_sorted.csv with {len(sorted_log)} packets.")

def monitor_clients():
    current_time = time.time()
    with devices_lock:
        online_count = 0
        offline_count = 0
        for device_id, state in devices.items():
            if state['status'] == 'online':
                if current_time - state['last_heartbeat'] > HEARTBEAT_TIMEOUT:
                    state['status'] = 'offline'
                    print(f"[TIMEOUT] Device {device_id} offline (heartbeat timeout)")
                    offline_count += 1
                else:
                    online_count += 1
            else:
                offline_count += 1
        if len(devices) > 0:
            print(f"[MONITOR] Clients: {online_count} online, {offline_count} offline")

def handle_packet(sock, data, addr):
    """Handle incoming packet - thread-safe for concurrent execution"""
    
    with stats_lock:
        stats['total_received'] += 1
    
    if len(data) < HEADER_STRUCT.size:
        print(f"[ERROR] Packet too small: {len(data)} bytes")
        return
    
    header_data = data[:HEADER_STRUCT.size]
    version_type, device_id, seq_num, timestamp, flags, batch_count, received_checksum = \
        HEADER_STRUCT.unpack(header_data)
    
    header_without_checksum = struct.pack("!BBHIBB", version_type, device_id,
                                         seq_num, timestamp, flags, batch_count)
    payload = data[HEADER_STRUCT.size:]
    data_for_checksum = header_without_checksum + payload
    calculated_checksum = calculate_checksum(data_for_checksum)
    
    checksum_valid = (calculated_checksum == received_checksum)
    if not checksum_valid:
        with stats_lock:
            stats['checksum_failures'] += 1
        print(f"[ERROR] Checksum mismatch from device {device_id} seq={seq_num}")
        return
    else:
        with stats_lock:
            stats['checksum_successes'] += 1
    
    msg_type = version_type & 0x0F
    is_encrypted = (flags & 0x01) != 0
    
    arrival_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    packet_time = datetime.fromtimestamp(timestamp / 1000.0).strftime('%Y-%m-%d %H:%M:%S')
    
    # Thread-safe device state access
    with devices_lock:
        if device_id not in devices:
            devices[device_id] = {
                'addr': addr,
                'last_seq': -1,
                'expected_seq': 2,
                'last_heartbeat': time.time(),
                'status': 'online',
                'received_seqs': set(),
                'init_received': False,
                'lock': threading.Lock()  # Per-device lock for fine-grained locking
            }
        device_state = devices[device_id]
    
    # Use per-device lock for this device's state updates
    with device_state.get('lock', threading.Lock()):
        device_state['last_heartbeat'] = time.time()
        device_state['status'] = 'online'
        
        # -------------------------------------------------
        # INIT PACKET
        # -------------------------------------------------
        if msg_type == MSG_INIT:
            if not device_state['init_received']:
                device_state['init_received'] = True
                device_state['addr'] = addr
                print(f"[INIT] Device {device_id} registered ✓")
                
                with csv_log_lock:
                    csv_log.append({
                        'device_id': device_id,
                        'seq': seq_num,
                        'timestamp': packet_time,
                        'arrival_time': arrival_time,
                        'msg_type': 'INIT',
                        'duplicate': 0,
                        'gap': 0,
                        'checksum_valid': checksum_valid,
                        'encrypted': False,
                        'values': '[]'
                    })

        # -------------------------------------------------
        # HEARTBEAT (ALWAYS NON-DUPLICATE)
        # -------------------------------------------------
        elif msg_type == MSG_HEARTBEAT:
            with stats_lock:
                stats['heartbeats'] += 1
            
            print(f"[HEARTBEAT] Device {device_id} seq={seq_num} (fixed, NOT retransmitted) ✓")

            with csv_log_lock:
                csv_log.append({
                    'device_id': device_id,
                    'seq': seq_num,
                    'timestamp': packet_time,
                    'arrival_time': arrival_time,
                    'msg_type': 'HEARTBEAT',
                    'duplicate': 0,
                    'gap': 0,
                    'checksum_valid': checksum_valid,
                    'encrypted': False,
                    'values': '[]'
                })

        # -------------------------------------------------
        # DATA PACKET
        # -------------------------------------------------
        elif msg_type == MSG_DATA:
            with stats_lock:
                stats['data_packets'] += 1
            
            is_duplicate = seq_num in device_state['received_seqs']
            
            gap_detected = 0
            if not is_duplicate:
                if seq_num > device_state['expected_seq']:
                    missing = [s for s in range(device_state['expected_seq'], seq_num)
                               if s not in device_state['received_seqs']]
                    if missing:
                        gap_detected = 1
                        with stats_lock:
                            stats['gaps_detected'] += 1
                        print(f"[GAP] Device {device_id}: missing seq {missing[0]} to {missing[-1]}")
            
            # Decryption
            values = []
            if is_encrypted:
                try:
                    decrypted_payload = simple_decrypt(payload)
                    with stats_lock:
                        stats['decrypted_packets'] += 1
                    print(f"[DECRYPT] Device {device_id} seq={seq_num} decrypted successfully 🔒")
                    
                    offset = 0
                    while offset + 5 <= len(decrypted_payload):
                        sensor_type, value = struct.unpack("!Bf", decrypted_payload[offset:offset+5])
                        values.append(round(value, 2))
                        offset += 5
                except Exception as e:
                    with stats_lock:
                        stats['decryption_failures'] += 1
                    print(f"[ERROR] Decryption failed: {e}")
            else:
                offset = 0
                while offset + 5 <= len(payload):
                    sensor_type, value = struct.unpack("!Bf", payload[offset:offset+5])
                    values.append(round(value, 2))
                    offset += 5
            
            values_str = str(values) if len(values) <= 3 else f"[{values[0]}, {values[1]}, {values[2]}]..."
            
            if is_duplicate:
                with stats_lock:
                    stats['duplicates'] += 1
                print(f"[DUPLICATE] Device {device_id} seq={seq_num} (already processed)")
                send_ack(sock, addr, seq_num, device_id)
                print(f"[ACK] Sent ACK for seq={seq_num} to device {device_id} ✓")
                with stats_lock:
                    stats['acks_resent'] += 1
            else:
                device_state['received_seqs'].add(seq_num)
                next_expected = seq_num + 1
                while next_expected in device_state['received_seqs']:
                    next_expected += 1
                device_state['expected_seq'] = next_expected
                
                print(f"[DATA] Device {device_id} seq={seq_num} batch={batch_count} vals={values_str} 🔒✓")
                send_ack(sock, addr, seq_num, device_id)
                print(f"[ACK] Sent ACK for seq={seq_num} to device {device_id} ✓")
                with stats_lock:
                    stats['acks_sent'] += 1
                
            if seq_num > device_state['last_seq']:
                device_state['last_seq'] = seq_num
            
            with csv_log_lock:
                csv_log.append({
                    'device_id': device_id,
                    'seq': seq_num,
                    'timestamp': packet_time,
                    'arrival_time': arrival_time,
                    'msg_type': 'DATA',
                    'duplicate': 1 if is_duplicate else 0,
                    'gap': gap_detected,
                    'checksum_valid': checksum_valid,
                    'encrypted': is_encrypted,
                    'values': str(values)
                })

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((SERVER_IP, SERVER_PORT))
    sock.settimeout(0.1)  # Shorter timeout for more responsive thread pool
    
    print(f"[SERVER] Listening on {SERVER_IP}:{SERVER_PORT}")
    print(f"[CONFIG] Heartbeat timeout: {HEARTBEAT_TIMEOUT}s (client marked offline if no heartbeat)")
    print(f"[CONFIG] Heartbeats are NOT retransmitted (lightweight design)")
    print(f"[SERVER] Multi-client support enabled with {MAX_WORKERS} worker threads")
    
    last_monitor = time.time()
    
    # Create thread pool for handling packets concurrently
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        try:
            while running:
                try:
                    data, addr = sock.recvfrom(BUFFER_SIZE)
                    # Submit packet handling to thread pool for concurrent processing
                    executor.submit(handle_packet, sock, data, addr)
                except socket.timeout:
                    pass
                except Exception as e:
                    if running:
                        print(f"[ERROR] Receive error: {e}")
                
                if time.time() - last_monitor >= 5.0:
                    monitor_clients()
                    last_monitor = time.time()
        
        except KeyboardInterrupt:
            graceful_exit()
        finally:
            sock.close()

if __name__ == "__main__":
    main()