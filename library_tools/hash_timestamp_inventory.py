#!/usr/bin/env python3
"""
Hash and Timestamp Script for iOS Files
Reads output filename from input.txt, scans iCloud temp folder, outputs JSON to Done folder
"""

import os
import json
import hashlib
from datetime import datetime
from pathlib import Path

# Set at runtime using CLI arguments.
TEMP_FOLDER = None
DONE_FOLDER = None
INPUT_FILE = None

# Supported file types
SUPPORTED_EXTENSIONS = {
    '.mp4', '.mov', '.avi', '.mkv', '.m4v',  # Video
    '.jpg', '.jpeg', '.png', '.gif', '.webp', '.heic',  # Images
    '.pdf',  # PDF
    '.txt', '.md', '.doc', '.docx',  # Documents
    '.pages',  # Apple Pages
    '.m4a', '.mp3', '.wav', '.aac', '.flac',  # Audio
    '.aiff', '.opus'  # More audio
}

def read_output_name():
    """Read the desired JSON filename from input.txt"""
    try:
        with open(INPUT_FILE, 'r') as f:
            name = f.read().strip()
            if not name:
                print("Error: input.txt is empty. Please add a filename.")
                return None
            return name
    except FileNotFoundError:
        print(f"Error: {INPUT_FILE} not found.")
        return None

def hash_file(filepath, algorithm='sha256', chunk_size=65536):
    """Calculate hash of a file"""
    hasher = hashlib.new(algorithm)
    try:
        with open(filepath, 'rb') as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()
    except Exception as e:
        return f"Error: {str(e)}"

def get_file_size(filepath):
    """Get file size in bytes"""
    try:
        return os.path.getsize(filepath)
    except:
        return 0

def scan_and_hash():
    """Scan temp folder, hash all files, return list of records"""
    records = []
    
    if not os.path.exists(TEMP_FOLDER):
        print(f"Error: Temp folder not found at {TEMP_FOLDER}")
        return records
    
    print(f"Scanning: {TEMP_FOLDER}")
    
    try:
        for root, dirs, files in os.walk(TEMP_FOLDER):
            for filename in files:
                filepath = os.path.join(root, filename)
                ext = os.path.splitext(filename)[1].lower()
                
                # Only process supported file types
                if ext not in SUPPORTED_EXTENSIONS:
                    continue
                
                print(f"Processing: {filename}...", end=" ")
                
                file_hash = hash_file(filepath)
                file_size = get_file_size(filepath)
                timestamp = datetime.utcnow().isoformat() + "Z"
                
                record = {
                    "filename": filename,
                    "filepath": filepath,
                    "extension": ext,
                    "hash_sha256": file_hash,
                    "file_size_bytes": file_size,
                    "timestamp_utc": timestamp,
                    "relative_path": os.path.relpath(filepath, TEMP_FOLDER)
                }
                
                records.append(record)
                print("✓")
    
    except Exception as e:
        print(f"Error during scan: {str(e)}")
    
    return records

def save_json(records, output_name):
    """Save records to JSON file in Done folder"""
    if not os.path.exists(DONE_FOLDER):
        try:
            os.makedirs(DONE_FOLDER, exist_ok=True)
            print(f"Created Done folder: {DONE_FOLDER}")
        except Exception as e:
            print(f"Error creating Done folder: {str(e)}")
            return False
    
    # Ensure .json extension
    if not output_name.endswith('.json'):
        output_name += '.json'
    
    if Path(output_name).name != output_name:
        raise ValueError("Output name must be a filename")
    output_path = os.path.join(DONE_FOLDER, output_name)
    
    try:
        output_data = {
            "metadata": {
                "script_run_timestamp_utc": datetime.utcnow().isoformat() + "Z",
                "total_files_processed": len(records),
                "temp_folder_scanned": TEMP_FOLDER
            },
            "files": records
        }
        
        with open(output_path, 'x', encoding='utf-8') as f:
            json.dump(output_data, f, indent=2)
        
        print(f"\n✓ JSON saved: {output_path}")
        print(f"✓ Total files: {len(records)}")
        return True
    
    except Exception as e:
        print(f"Error saving JSON: {str(e)}")
        return False

def main():
    import argparse
    global TEMP_FOLDER, DONE_FOLDER, INPUT_FILE
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("name_file", type=Path, help="Text file containing a report filename")
    args=p.parse_args()
    TEMP_FOLDER, DONE_FOLDER, INPUT_FILE = map(str, (args.source,args.destination,args.name_file))
    """Main execution"""
    print("=" * 60)
    print("Hash and Timestamp Script")
    print("=" * 60)
    
    # Read output filename
    output_name = read_output_name()
    if not output_name:
        return
    
    print(f"Output filename: {output_name}")
    print()
    
    # Scan and hash
    records = scan_and_hash()
    
    if not records:
        print("No supported files found in temp folder.")
        return
    
    print()
    
    # Save to JSON
    if save_json(records, output_name):
        print("\n✓ Done. Ready to zip and move.")
    else:
        print("\n✗ Failed to save JSON.")

if __name__ == "__main__":
    main()
