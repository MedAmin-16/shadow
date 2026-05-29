if tmux has-session -t ShadowTwin_Core 2>/dev/null; then echo "ShadowTwin_Core is running. Recent activity:"; tail -n 20 live_stream.log; fi
