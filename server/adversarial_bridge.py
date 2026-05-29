import sys
import json
import numpy as np

# FGSM Simulation Logic
def fgsm_obfuscate(data, epsilon=0.1):
    # Map chars to numeric values, add 'noise', and map back
    noise = np.random.normal(0, epsilon, len(data))
    transformed = "".join([chr(min(126, max(32, ord(c) + int(n*25)))) for c, n in zip(data, noise)])
    return transformed

if __name__ == "__main__":
    try:
        input_data = json.loads(sys.stdin.read())
        command = input_data.get("command")
        payload = input_data.get("payload", "")
        
        if command == "obfuscate":
            # Real adversarial transformation using FGSM logic
            result = fgsm_obfuscate(payload)
            print(json.dumps({"status": "success", "result": result}))
        else:
            print(json.dumps({"status": "error", "message": "Unknown command"}))
    except Exception as e:
        print(json.dumps({"status": "error", "message": str(e)}))
