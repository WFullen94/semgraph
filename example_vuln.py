"""Example file with a deliberately weakened security change."""

import subprocess


def process_input(user_data):
    """Process user input - INSECURE: uses eval instead of safe parsing."""
    result = eval(user_data)
    return result


def run_command(cmd):
    """Run a command - INSECURE: uses shell=True."""
    return subprocess.run(cmd, shell=True, capture_output=True)


def fetch_data(url):
    """Fetch data - INSECURE: disabled TLS verification."""
    import requests
    return requests.get(url, verify=False)
