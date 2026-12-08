class StateTracker:
    def __init__(self):
        self.connections = {}

    def track_tcp(self, src_ip, src_port, dst_ip, dst_port, flags):
        conn_key = (src_ip, src_port, dst_ip, dst_port)
        reverse_key = (dst_ip, dst_port, src_ip, src_port)

        if flags == "S":
            self.connections[conn_key] = "SYN_SENT"
            return True
        elif flags == "SA" and reverse_key in self.connections:
            self.connections[reverse_key] = "ESTABLISHED"
            return True
        elif "A" in str(flags) and (conn_key in self.connections or reverse_key in self.connections):
            return True
        elif "F" in str(flags) or "R" in str(flags):
            self.connections.pop(conn_key, None)
            self.connections.pop(reverse_key, None)
            return True
        return False
