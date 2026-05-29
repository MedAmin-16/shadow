
import { emitToScan } from "./server/src/sockets/socketManager";

const scanId = "JOyFe_UXoagcbHzNCYD7d";
const testMessage = {
  id: `test-${Date.now()}`,
  timestamp: new Date().toISOString(),
  message: '🚀 CONNECTION VERIFIED: ShadowLogic is now Live!',
  type: 'success',
  scanId: scanId,
  agentLabel: 'SYSTEM'
};

console.log(`Attempting to emit test log to scan:${scanId}`);
try {
  // We need to wait for the server to be fully initialized in the actual process
  // but for a one-off script we'll just try to emit.
  // Note: This script needs to be run in the same context or via a trigger.
  // Since I can't easily run a script that hooks into the running process's io instance,
  // I will instead create a temporary route to trigger this.
  emitToScan(scanId, 'live_stream_log', testMessage);
  console.log("Emit call sent to socket manager");
} catch (err) {
  console.error("Failed to emit:", err);
}
