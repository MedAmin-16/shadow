import fs from 'fs';
import path from 'path';

const SESSION_FILE = path.join(process.cwd(), 'session_state.json');

export interface SessionState {
  status: 'idle' | 'running' | 'paused';
  last_updated: string;
  active_scan_id: string | null;
  target?: string;
}

export const sessionStateManager = {
  get: (): SessionState => {
    try {
      if (fs.existsSync(SESSION_FILE)) {
        return JSON.parse(fs.readFileSync(SESSION_FILE, 'utf-8'));
      }
    } catch (e) {
      console.error('Error reading session state:', e);
    }
    return { status: 'idle', last_updated: new Date().toISOString(), active_scan_id: null };
  },
  set: (state: Partial<SessionState>) => {
    const current = sessionStateManager.get();
    const updated = { ...current, ...state, last_updated: new Date().toISOString() };
    fs.writeFileSync(SESSION_FILE, JSON.stringify(updated, null, 2));
    return updated;
  }
};
