import subprocess
import time
import requests
import json
import os

# Kill existing panel
subprocess.run(['pkill', '-f', 'nfqws2-strategy serve'], capture_output=True)
time.sleep(2)

# Start panel
env = {
    'N2S_DATA': '/mnt/data/n2s-lab/src/test-data',
    'N2S_LISTEN': ':18093',
    'N2S_VERSION': 'test',
    'N2S_REPO': 'mytab0r/nfqws2-keenetic-strategy-selector'
}
proc = subprocess.Popen(
    ['/mnt/data/n2s-lab/src/target/release/nfqws2-strategy', 'serve', '-l', ':18093'],
    env={**os.environ, **env},
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL
)

time.sleep(3)

# Test API
try:
    resp = requests.get('http://localhost:18093/api/changelog', timeout=5)
    data = resp.json()
    print('source:', data.get('source'))
    print('entries:', len(data.get('entries', [])))
    print('version:', data.get('version'))
except Exception as e:
    print('Error:', e)

proc.terminate()