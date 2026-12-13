"""Run the five services in one demo container; expose only the gateway."""
import os
import signal
import subprocess
import sys
import time


def main():
    env = os.environ.copy()
    url = env['DATABASE_URL']
    for prefix in ('postgres://', 'postgresql://'):
        if url.startswith(prefix):
            url = 'postgresql+psycopg://' + url[len(prefix):]
            break
    env['DATABASE_URL'] = url
    services = {'audit': 8004, 'auth': 8001, 'risk': 8002, 'ai': 8003}
    for name, port in services.items():
        env[name.upper() + '_URL'] = f'http://127.0.0.1:{port}'
    env['WEB_CONCURRENCY'] = '1'
    children = []
    def stop(*_):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        for name, port in [*services.items(), ('gateway', int(env.get('PORT', '10000')))]:
            children.append(subprocess.Popen([sys.executable, '-m', 'uvicorn', f'{name}_service.main:app', '--host', '0.0.0.0' if name == 'gateway' else '127.0.0.1', '--port', str(port), '--workers', '1'], env=env))
        while True:
            if any(p.poll() is not None for p in children):
                raise SystemExit('A RiskLens service exited')
            time.sleep(1)
    finally:
        for p in children:
            if p.poll() is None:
                p.terminate()
        for p in children:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

if __name__ == '__main__':
    main()
