class DPIInspector:
    def __init__(self, signatures):
        self.signatures = [sig.lower() for sig in signatures]

    def inspect_payload(self, raw_payload):
        if not raw_payload:
            return False, "Clean"
        try:
            decoded_data = raw_payload.decode("utf-8", errors="ignore").lower()
            for sig in self.signatures:
                if sig in decoded_data:
                    return True, f"DPI Threat Detected (Signature: {sig})"
        except Exception:
            pass
        return False, "Clean"
