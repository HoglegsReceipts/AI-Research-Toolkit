import sys
import subprocess
import json

def analyze_text(input_text, model='gemma2:9b'):
    # Prompt for intelligent analysis (customize as needed)
    prompt = f"""
    You are an expert analyst. Analyze this input (code, log, or text):
    {input_text}
    
    Provide:
    1. A concise synopsis of what's happening.
    2. A step-by-step breakdown in plain English.
    3. Potential root causes or what likely transpired.
    4. Optional: Top 5-10 keywords.
    Keep it readable and under 1000 words.
    """
    
    # Run Ollama locally via subprocess (no API)
    process = subprocess.Popen(
        ['ollama', 'run', model],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding='utf-8'
    )
    
    # Send prompt and get response
    stdout, stderr = process.communicate(prompt + '\n')
    if process.returncode:
        print(f"Error: {stderr}")
        sys.exit(1)
    
    return stdout.strip()

if __name__ == "__main__":
    text = sys.stdin.read().strip()
    if not text:
        raise SystemExit("No input provided")
    print(analyze_text(text))
