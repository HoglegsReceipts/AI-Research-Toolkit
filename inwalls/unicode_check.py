#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unicode Security Checker - Core Engine
Desktop edition
"""

import unicodedata
import re
import json
from collections import defaultdict, Counter
from pathlib import Path
from datetime import datetime
import sys

class UnicodeSecurityChecker:
    """Main Unicode analysis engine"""

    # Invisible character categories
    INVISIBLE_CHARS = {
        'zero_width': [
            '\u200b',  # Zero Width Space
            '\u200c',  # Zero Width Non-Joiner
            '\u200d',  # Zero Width Joiner
            '\ufeff',  # Zero Width No-Break Space
            '\u202a', '\u202b', '\u202c', '\u202d', '\u202e',  # Bidi controls
        ],
        'control': list(chr(i) for i in range(0x00, 0x20)) + [chr(0x7f)],
        'format': [chr(i) for i in range(0x200e, 0x2065)],
    }

    # Bidirectional control characters
    BIDI_CONTROLS = {
        '\u202a': 'LRE (Left-to-Right Embedding)',
        '\u202b': 'RLE (Right-to-Left Embedding)',
        '\u202c': 'PDF (Pop Directional Formatting)',
        '\u202d': 'LRO (Left-to-Right Override)',
        '\u202e': 'RLO (Right-to-Left Override)',
        '\u2066': 'LRI (Left-to-Right Isolate)',
        '\u2067': 'RLI (Right-to-Left Isolate)',
        '\u2068': 'FSI (First Strong Isolate)',
        '\u2069': 'PDI (Pop Directional Isolate)',
    }

    # Script detection patterns
    SCRIPTS = {
        'Latin': r'[\u0041-\u005a\u0061-\u007a]',
        'Cyrillic': r'[\u0400-\u04ff]',
        'Greek': r'[\u0370-\u03ff]',
        'Arabic': r'[\u0600-\u06ff]',
        'Hebrew': r'[\u0590-\u05ff]',
        'CJK': r'[\u4e00-\u9fff\u3400-\u4dbf\u3040-\u309f\u30a0-\u30ff]',
        'Devanagari': r'[\u0900-\u097f]',
        'Thai': r'[\u0e00-\u0e7f]',
    }

    def __init__(self, input_file='input.txt', output_file='output.txt',
                 findings_file='findings.txt', confusables_file='confusables.txt'):
        self.input_file = input_file
        self.output_file = output_file
        self.findings_file = findings_file
        self.confusables_file = confusables_file
        self.content = ""
        self.findings = []
        self.stats = defaultdict(int)
        self.homoglyphs_db = {}

    def load_file(self):
        """Load entire input.txt file"""
        try:
            with open(self.input_file, 'r', encoding='utf-8') as f:
                self.content = f.read()
            print(f"✓ Loaded {len(self.content)} characters from {self.input_file}")
            return True
        except FileNotFoundError:
            print(f"✗ Error: {self.input_file} not found")
            return False
        except Exception as e:
            print(f"✗ Error loading file: {e}")
            return False

    def detect_invisible_chars(self):
        """Detect all invisible/suspicious characters"""
        results = []

        for pos, char in enumerate(self.content):
            char_info = {
                'position': pos,
                'character': char,
                'codepoint': f'U+{ord(char):04X}',
                'name': 'UNKNOWN',
                'category': unicodedata.category(char),
                'type': None,
                'context': self.get_context(pos)
            }

            # Zero-width characters
            if char in self.INVISIBLE_CHARS['zero_width']:
                char_info['type'] = 'ZERO_WIDTH'
                char_info['name'] = unicodedata.name(char, 'UNKNOWN')
                results.append(char_info)
                self.stats['zero_width'] += 1

            # Control characters
            elif char in self.INVISIBLE_CHARS['control']:
                if ord(char) > 0:  # Skip null
                    char_info['type'] = 'CONTROL'
                    char_info['name'] = unicodedata.name(char, f'CONTROL-{ord(char)}')
                    results.append(char_info)
                    self.stats['control'] += 1

            # Format characters
            elif unicodedata.category(char) in ('Cf', 'Cc', 'Zs', 'Zl', 'Zp'):
                if char not in '\n\t\r ':  # Exclude normal whitespace
                    char_info['type'] = 'FORMAT'
                    char_info['name'] = unicodedata.name(char, 'UNNAMED')
                    results.append(char_info)
                    self.stats['format'] += 1

        return results

    def detect_combining_marks(self):
        """Detect combining diacritical marks"""
        results = []

        for pos, char in enumerate(self.content):
            category = unicodedata.category(char)

            # Categories: Mn (Nonspacing Mark), Mc (Spacing Mark), Me (Enclosing Mark)
            if category in ('Mn', 'Mc', 'Me'):
                results.append({
                    'position': pos,
                    'character': char,
                    'codepoint': f'U+{ord(char):04X}',
                    'name': unicodedata.name(char, 'UNKNOWN'),
                    'category': category,
                    'context': self.get_context(pos),
                    'base_char': self.content[pos-1] if pos > 0 else 'START'
                })
                self.stats['combining_marks'] += 1

        return results

    def analyze_normalization(self):
        """Analyze NFC/NFD/NFKC/NFKD normalization forms"""
        results = {
            'original_length': len(self.content),
            'differences': []
        }

        nfc = unicodedata.normalize('NFC', self.content)
        nfd = unicodedata.normalize('NFD', self.content)
        nfkc = unicodedata.normalize('NFKC', self.content)
        nfkd = unicodedata.normalize('NFKD', self.content)

        results['nfc'] = {'length': len(nfc), 'changed': self.content != nfc}
        results['nfd'] = {'length': len(nfd), 'changed': self.content != nfd}
        results['nfkc'] = {'length': len(nfkc), 'changed': self.content != nfkc}
        results['nfkd'] = {'length': len(nfkd), 'changed': self.content != nfkd}

        # Find positions where normalization differs
        if self.content != nfc:
            for i, (orig, norm) in enumerate(zip(self.content, nfc)):
                if orig != norm:
                    results['differences'].append({
                        'position': i,
                        'original': f'U+{ord(orig):04X}',
                        'nfc': f'U+{ord(norm):04X}',
                        'context': self.get_context(i)
                    })

        return results

    def detect_mixed_scripts(self):
        """Detect mixed script usage"""
        results = {'scripts_detected': {}, 'mixed_runs': []}

        for script_name, pattern in self.SCRIPTS.items():
            matches = re.finditer(pattern, self.content)
            positions = [m.start() for m in matches]
            if positions:
                results['scripts_detected'][script_name] = len(positions)
                self.stats['scripts_detected'] += 1

        # Detect script transitions (potential spoofing)
        current_script = None
        run_start = 0

        for pos, char in enumerate(self.content):
            detected_script = None

            for script_name, pattern in self.SCRIPTS.items():
                if re.match(pattern, char):
                    detected_script = script_name
                    break

            if detected_script != current_script:
                if current_script is not None:
                    results['mixed_runs'].append({
                        'start': run_start,
                        'end': pos,
                        'script': current_script,
                        'text': self.content[run_start:pos][:50]
                    })
                current_script = detected_script
                run_start = pos

        return results

    def generate_confusables(self):
        """Generate homoglyph/confusable character database"""
        confusables = {
            'latin_cyrillic': {
                'A': 'А', 'B': 'В', 'C': 'С', 'E': 'Е', 'H': 'Н', 'K': 'К',
                'M': 'М', 'N': 'Н', 'O': 'О', 'P': 'Р', 'T': 'Т', 'X': 'Х',
                'a': 'а', 'e': 'е', 'o': 'о', 'p': 'р', 'x': 'х', 'y': 'у',
                'c': 'с', 'h': 'һ',
            },
            'latin_greek': {
                'A': 'Α', 'B': 'Β', 'E': 'Ε', 'Z': 'Ζ', 'H': 'Η', 'I': 'Ι',
                'K': 'Κ', 'M': 'Μ', 'N': 'Ν', 'O': 'Ο', 'P': 'Ρ', 'T': 'Τ',
                'Y': 'Υ', 'X': 'Χ', 'o': 'ο', 'v': 'ν',
            },
            'dots_and_accents': {
                '.': '•',
                '!': 'ǃ',
            }
        }

        # Save confusables
        with open(self.confusables_file, 'w', encoding='utf-8') as f:
            f.write("# Unicode Confusables Database\n")
            f.write(f"# Generated: {datetime.now().isoformat()}\n\n")

            for category, pairs in confusables.items():
                f.write(f"\n## {category.upper()}\n")
                for latin, look_alike in pairs.items():
                    f.write(f"{latin} (U+{ord(latin):04X}) ↔ {look_alike} (U+{ord(look_alike):04X})\n")

        return confusables

    def homoglyph_analysis(self):
        """Analyze homoglyphs in content"""
        confusables = self.generate_confusables()
        results = []

        flat_confusables = {}
        for category, pairs in confusables.items():

            # Add reverse mapping
            for k, v in pairs.items():
                flat_confusables[v] = k

        for pos, char in enumerate(self.content):
            if char in flat_confusables:
                results.append({
                    'position': pos,
                    'character': char,
                    'codepoint': f'U+{ord(char):04X}',
                    'looks_like': flat_confusables[char],
                    'looks_like_code': f'U+{ord(flat_confusables[char]):04X}',
                    'context': self.get_context(pos),
                    'risk': 'REVIEW'
                })
                self.stats['homoglyphs'] += 1

        return results

    def collision_analysis(self):
        """Detect character collisions and ambiguities"""
        results = []
        char_positions = defaultdict(list)

        # Map all characters to positions
        for pos, char in enumerate(self.content):
            char_positions[char].append(pos)

        # Find characters that appear very similar
        if len(char_positions) > 512:
            raise ValueError("Use an excerpt with at most 512 distinct code points")
        for char, positions in char_positions.items():
            if len(positions) > 1:
                # Check if similar chars exist nearby
                for other_char, other_positions in char_positions.items():
                    if char != other_char:
                        if self.visual_similarity(char, other_char) > 0.7:
                            results.append({
                                'character1': char,
                                'codepoint1': f'U+{ord(char):04X}',
                                'character2': other_char,
                                'codepoint2': f'U+{ord(other_char):04X}',
                                'similarity': f'{self.visual_similarity(char, other_char)*100:.1f}%',
                                'positions1': len(positions),
                                'positions2': len(other_positions),
                            })

        # Remove duplicates
        seen = set()
        unique_results = []
        for r in results:
            key = tuple(sorted([r['codepoint1'], r['codepoint2']]))
            if key not in seen:
                seen.add(key)
                unique_results.append(r)

        return unique_results

    def visual_similarity(self, char1, char2):
        """Calculate visual similarity between two characters (0-1 scale)"""
        try:
            name1 = unicodedata.name(char1, '').lower()
            name2 = unicodedata.name(char2, '').lower()

            # Simple Jaccard similarity on character names
            if not name1 or not name2:
                return 0

            set1 = set(name1.split())
            set2 = set(name2.split())

            if not set1 or not set2:
                return 0

            intersection = len(set1 & set2)
            union = len(set1 | set2)

            return intersection / union if union > 0 else 0
        except:
            return 0

    def bidi_visualization(self):
        """Visualize bidirectional control characters"""
        results = []

        for pos, char in enumerate(self.content):
            if char in self.BIDI_CONTROLS:
                results.append({
                    'position': pos,
                    'character': repr(char),
                    'codepoint': f'U+{ord(char):04X}',
                    'name': self.BIDI_CONTROLS[char],
                    'context': self.get_context(pos),
                    'context_display': self.get_context_display(pos, 20)
                })
                self.stats['bidi_controls'] += 1

        return results

    def neighborhood_view(self, pos, radius=10):
        """Get character neighborhood around position"""
        start = max(0, pos - radius)
        end = min(len(self.content), pos + radius + 1)

        neighborhood = []
        for i in range(start, end):
            char = self.content[i]
            neighborhood.append({
                'position': i,
                'character': char if char not in '\n\t\r' else repr(char),
                'is_target': i == pos,
                'category': unicodedata.category(char),
            })

        return neighborhood

    def get_context(self, pos, length=5):
        """Get context around a character"""
        start = max(0, pos - length)
        end = min(len(self.content), pos + length + 1)
        return self.content[start:end].replace('\n', '↵').replace('\t', '→')

    def get_context_display(self, pos, length=20):
        """Get context for display with pointer"""
        start = max(0, pos - length)
        end = min(len(self.content), pos + length + 1)
        before = self.content[start:pos].replace('\n', '↵').replace('\t', '→')
        target = self.content[pos].replace('\n', '↵').replace('\t', '→')
        after = self.content[pos+1:end].replace('\n', '↵').replace('\t', '→')

        return f"...{before}[{target}]{after}..."

    def generate_report(self):
        """Generate comprehensive human-readable report"""
        report = []
        report.append("=" * 80)
        report.append("UNICODE SECURITY ANALYSIS REPORT")
        report.append("=" * 80)
        report.append(f"\nGenerated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"File: {self.input_file}\n")

        # ========== EXECUTIVE SUMMARY ==========
        report.append("\n" + "=" * 80)
        report.append("EXECUTIVE SUMMARY")
        report.append("=" * 80)

        report.append("Review indicators individually. Ordinary multilingual text can trigger matches.")
        report.append(f"Characters: {len(self.content)}")
        # ========== INVISIBLE CHARACTERS ==========
        invisible_findings = self.detect_invisible_chars()
        report.append("\n" + "=" * 80)
        report.append(f"INVISIBLE CHARACTERS DETECTED: {len(invisible_findings)}")
        report.append("=" * 80)

        if invisible_findings:
            report.append(f"\n{'POS':<8} {'TYPE':<15} {'CODEPOINT':<12} {'NAME':<30} {'CONTEXT':<20}")
            report.append("-" * 85)
            for finding in invisible_findings[:50]:  # Limit to 50
                pos = finding['position']
                ftype = finding['type']
                code = finding['codepoint']
                name = finding['name'][:28]
                context = finding['context'][:18]
                report.append(f"{pos:<8} {ftype:<15} {code:<12} {name:<30} {context:<20}")
            if len(invisible_findings) > 50:
                report.append(f"\n... and {len(invisible_findings) - 50} more invisible characters")
        else:
            report.append("\n✓ No invisible characters detected")

        # ========== COMBINING MARKS ==========
        combining_findings = self.detect_combining_marks()
        report.append("\n" + "=" * 80)
        report.append(f"COMBINING MARKS DETECTED: {len(combining_findings)}")
        report.append("=" * 80)

        if combining_findings:
            report.append(f"\n{'POS':<8} {'MARK':<8} {'CODEPOINT':<12} {'NAME':<30} {'BASE':<8}")
            report.append("-" * 68)
            for finding in combining_findings[:30]:
                pos = finding['position']
                char = finding['character']
                code = finding['codepoint']
                name = finding['name'][:28]
                base = str(finding['base_char'])[:6]
                report.append(f"{pos:<8} {char:<8} {code:<12} {name:<30} {base:<8}")
            if len(combining_findings) > 30:
                report.append(f"\n... and {len(combining_findings) - 30} more combining marks")
        else:
            report.append("\n✓ No combining marks detected")

        # ========== NORMALIZATION ANALYSIS ==========
        norm_findings = self.analyze_normalization()
        report.append("\n" + "=" * 80)
        report.append("UNICODE NORMALIZATION ANALYSIS")
        report.append("=" * 80)

        report.append(f"\nOriginal Length: {norm_findings['original_length']} characters")
        report.append(f"\nNormalization Forms:")
        report.append(f"  NFC:  {norm_findings['nfc']['length']} chars {'(CHANGED)' if norm_findings['nfc']['changed'] else '(same)'}")
        report.append(f"  NFD:  {norm_findings['nfd']['length']} chars {'(CHANGED)' if norm_findings['nfd']['changed'] else '(same)'}")
        report.append(f"  NFKC: {norm_findings['nfkc']['length']} chars {'(CHANGED)' if norm_findings['nfkc']['changed'] else '(same)'}")
        report.append(f"  NFKD: {norm_findings['nfkd']['length']} chars {'(CHANGED)' if norm_findings['nfkd']['changed'] else '(same)'}")

        if norm_findings['differences']:
            report.append(f"\nNormalization Differences Found: {len(norm_findings['differences'])}")
            report.append(f"\n{'POS':<8} {'ORIGINAL':<12} {'NFC':<12} {'CONTEXT':<30}")
            report.append("-" * 62)
            for diff in norm_findings['differences'][:20]:
                report.append(f"{diff['position']:<8} {diff['original']:<12} {diff['nfc']:<12} {diff['context']:<30}")
            if len(norm_findings['differences']) > 20:
                report.append(f"\n... and {len(norm_findings['differences']) - 20} more differences")

        # ========== MIXED SCRIPT DETECTION ==========
        mixed_findings = self.detect_mixed_scripts()
        report.append("\n" + "=" * 80)
        report.append("MIXED SCRIPT DETECTION")
        report.append("=" * 80)

        if mixed_findings['scripts_detected']:
            report.append(f"\nScripts Detected: {len(mixed_findings['scripts_detected'])}")
            for script, count in sorted(mixed_findings['scripts_detected'].items(), key=lambda x: x[1], reverse=True):
                report.append(f"  {script:<15} {count:>5} occurrences")
        else:
            report.append("\n✓ Single script detected (or no scripts detected)")

        if mixed_findings['mixed_runs']:
            report.append(f"\nScript Transitions: {len(mixed_findings['mixed_runs'])}")
            report.append(f"\n{'START':<8} {'END':<8} {'SCRIPT':<15} {'PREVIEW':<40}")
            report.append("-" * 71)
            for run in mixed_findings['mixed_runs'][:20]:
                report.append(f"{run['start']:<8} {run['end']:<8} {run['script']:<15} {run['text']:<40}")
            if len(mixed_findings['mixed_runs']) > 20:
                report.append(f"\n... and {len(mixed_findings['mixed_runs']) - 20} more transitions")

        # ========== HOMOGLYPH ANALYSIS ==========
        homoglyph_findings = self.homoglyph_analysis()
        report.append("\n" + "=" * 80)
        report.append(f"HOMOGLYPH ANALYSIS: {len(homoglyph_findings)}")
        report.append("=" * 80)

        if homoglyph_findings:
            report.append(f"\n{'POS':<8} {'CHAR':<8} {'LOOKS LIKE':<12} {'CODEPOINTS':<25} {'RISK':<8}")
            report.append("-" * 61)
            for finding in homoglyph_findings[:30]:
                pos = finding['position']
                char = finding['character']
                looks = finding['looks_like']
                codes = f"{finding['codepoint']}→{finding['looks_like_code']}"
                risk = finding['risk']
                report.append(f"{pos:<8} {char:<8} {looks:<12} {codes:<25} {risk:<8}")
            if len(homoglyph_findings) > 30:
                report.append(f"\n... and {len(homoglyph_findings) - 30} more homoglyphs")
        else:
            report.append("\n✓ No dangerous homoglyphs detected")

        # ========== COLLISION ANALYSIS ==========
        collision_findings = self.collision_analysis()
        report.append("\n" + "=" * 80)
        report.append(f"CHARACTER COLLISION ANALYSIS: {len(collision_findings)}")
        report.append("=" * 80)

        if collision_findings:
            report.append(f"\n{'CHAR1':<8} {'CHAR2':<8} {'SIMILARITY':<12} {'CODE1':<12} {'CODE2':<12}")
            report.append("-" * 52)
            for finding in collision_findings[:20]:
                report.append(f"{finding['character1']:<8} {finding['character2']:<8} {finding['similarity']:<12} {finding['codepoint1']:<12} {finding['codepoint2']:<12}")
        else:
            report.append("\n✓ No significant character collisions detected")

        # ========== BIDIRECTIONAL CONTROLS ==========
        bidi_findings = self.bidi_visualization()
        report.append("\n" + "=" * 80)
        report.append(f"BIDIRECTIONAL CONTROL CHARACTERS: {len(bidi_findings)}")
        report.append("=" * 80)

        if bidi_findings:
            for finding in bidi_findings:
                report.append(f"\n[Position {finding['position']}] {finding['name']}")
                report.append(f"  Codepoint: {finding['codepoint']}")
                report.append(f"  Display:   {finding['context_display']}")
        else:
            report.append("\n✓ No bidirectional control characters detected")

        # ========== STATISTICS ==========
        report.append("\n" + "=" * 80)
        report.append("DETAILED STATISTICS")
        report.append("=" * 80)

        report.append(f"\nCharacter Type Breakdown:")
        for stat_type, count in sorted(self.stats.items()):
            if count > 0:
                report.append(f"  {stat_type:<25} {count:>5}")

        # ========== RECOMMENDATIONS ==========
        report.append("\n" + "=" * 80)
        report.append("SECURITY RECOMMENDATIONS")
        report.append("=" * 80)

        recommendations = []
        if self.stats['zero_width'] > 0:
            recommendations.append("Check zero-width characters against the writing system")
        if self.stats['bidi_controls'] > 0:
            recommendations.append("Compare logical and visual order around bidirectional controls")
        if self.stats['homoglyphs'] > 0:
            recommendations.append("Compare similar-looking characters with the expected spelling")
        if self.stats['combining_marks'] > 10:
            recommendations.append("Check whether combining marks are expected in this language")
        if mixed_findings['scripts_detected'] and len(mixed_findings['scripts_detected']) > 3:
            recommendations.append("Several scripts appear in this sample")
        if norm_findings['nfkc']['changed']:
            recommendations.append("ℹ INFO: Content normalizes differently (consider using NFC/NFKC)")

        if recommendations:
            for i, rec in enumerate(recommendations, 1):
                report.append(f"\n{i}. {rec}")
        else:
            report.append("\nNo additional review prompts")

        report.append("\n" + "=" * 80)
        report.append("END OF REPORT")
        report.append("=" * 80)

        return "\n".join(report)

    def generate_detailed_findings(self):
        """Generate detailed findings file"""
        findings = []
        findings.append("DETAILED UNICODE FINDINGS\n")
        findings.append(f"Generated: {datetime.now().isoformat()}\n")
        findings.append("=" * 100 + "\n")

        # Invisible characters with neighborhoods
        invisible = self.detect_invisible_chars()
        if invisible:
            findings.append(f"\n### INVISIBLE CHARACTERS ({len(invisible)} found)\n")
            for finding in invisible:
                findings.append(f"Position {finding['position']}: {finding['type']}")
                findings.append(f"  Codepoint: {finding['codepoint']}")
                findings.append(f"  Name:      {finding['name']}")
                findings.append(f"  Category:  {finding['category']}")
                findings.append(f"  Context:   {finding['context']}\n")

        # Combining marks with base characters
        combining = self.detect_combining_marks()
        if combining:
            findings.append(f"\n### COMBINING MARKS ({len(combining)} found)\n")
            for finding in combining:
                findings.append(f"Position {finding['position']}: {finding['name']}")
                findings.append(f"  Codepoint: {finding['codepoint']}")
                findings.append(f"  Category:  {finding['category']}")
                findings.append(f"  Base Char: {finding['base_char']}\n")

        # Homoglyphs
        homoglyphs = self.homoglyph_analysis()
        if homoglyphs:
            findings.append(f"\n### HOMOGLYPHS ({len(homoglyphs)} found)\n")
            for finding in homoglyphs:
                findings.append(f"Position {finding['position']}: {finding['character']} → {finding['looks_like']}")
                findings.append(f"  Original:   {finding['codepoint']}")
                findings.append(f"  Look-alike: {finding['looks_like_code']}")
                findings.append(f"  Risk:       {finding['risk']}\n")

        return "\n".join(findings)

    def export_to_file(self, report):
        """Export report to output.txt"""
        try:
            with open(self.output_file, 'w', encoding='utf-8') as f:
                f.write(report)
            print(f"✓ Report exported to {self.output_file}")
            return True
        except Exception as e:
            print(f"✗ Error exporting report: {e}")
            return False

    def export_findings_to_file(self, findings):
        """Export detailed findings to findings.txt"""
        try:
            with open(self.findings_file, 'w', encoding='utf-8') as f:
                f.write(findings)
            print(f"✓ Detailed findings exported to {self.findings_file}")
            return True
        except Exception as e:
            print(f"✗ Error exporting findings: {e}")
            return False

    def run_full_analysis(self):
        """Execute complete analysis pipeline"""
        print("\n" + "=" * 60)
        print("UNICODE SECURITY CHECKER")
        print("=" * 60)

        # Step 1: Load file
        print("\n[1/5] Loading file...")
        if not self.load_file():
            return False

        # Step 2: Run analyses
        print("[2/5] Running invisible character detection...")

        print("[3/5] Running normalization analysis...")
        self.stats['normalization_differs'] = any(unicodedata.normalize(form, self.content) != self.content for form in ('NFC', 'NFD', 'NFKC', 'NFKD'))

        print("[4/5] Generating report...")
        report = self.generate_report()

        print("[5/5] Exporting files...")
        self.export_to_file(report)

        findings = self.generate_detailed_findings()
        self.export_findings_to_file(findings)

        print("\n✓ Analysis Complete!")
        print(f"  Report: {self.output_file}")
        print(f"  Findings: {self.findings_file}")
        print(f"  Confusables: {self.confusables_file}")

        # Print summary to console


        return True



if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Inspect Unicode formatting and normalization.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--out", type=Path, default=Path("results/unicode"))
    args = parser.parse_args()
    if args.file.stat().st_size > 64000:
        parser.error("Choose a UTF-8 excerpt up to 64000 bytes")
    args.out.mkdir(parents=True, exist_ok=False)
    checker = UnicodeSecurityChecker(args.file, args.out/"report.txt", args.out/"findings.txt", args.out/"confusables.txt")
    if not checker.run_full_analysis() or not all(p.is_file() for p in (checker.output_file, checker.findings_file)):
        raise SystemExit(1)
