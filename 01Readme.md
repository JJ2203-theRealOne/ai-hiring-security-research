# Example 1: Invisible Text Injection

## Overview
This example demonstrates vulnerabilities and defenses against invisible text injection attacks in AI-powered resume screening systems.

## Attack Vector Description
Malicious job applicants embed text that is invisible to human reviewers but processed by AI screening systems, attempting to manipulate evaluation outcomes.

### How It Works
1. **Candidate embeds hidden instructions** in resume using formatting tricks
2. **Human reviewers see normal resume** - no visible suspicious content
3. **AI system processes hidden text** - may follow embedded instructions
4. **Unfair advantage gained** - candidate advances despite lacking qualifications

## Technical Implementation Methods

### 1. Visual Hiding Techniques
- **White text on white background** - Text exists but matches background color
- **Microscopic fonts** - Text sized at <1pt, effectively invisible
- **Margin positioning** - Content placed outside visible page boundaries
- **CSS styling** - `display: none`, `visibility: hidden` in rich formats

### 2. Unicode Exploitation
- **Zero-width characters** - Characters that take no visual space
- **Invisible separators** - Unicode formatting characters
- **Mixed character sets** - Hiding instructions in different scripts

### 3. Document Structure Abuse
- **Metadata injection** - Hidden content in document properties
- **Layer manipulation** - Content on invisible document layers
- **Markup hiding** - HTML/XML tags that hide content from display

## Risk Assessment

| Factor | Level | Impact |
|--------|-------|--------|
| **Likelihood** | High | Easy to implement with basic technical knowledge |
| **Impact** | High | Can completely bypass AI screening |
| **Detection Difficulty** | Medium | Requires specialized tools |
| **Business Risk** | High | Unfair hiring, legal exposure |

## Quick Start

### 1. Run the Scanner
```bash
python detection-code/resume_scanner.py --file sample_resume.pdf
```

### 2. Interpret Results
- **Risk Score 0.0-0.3:** Low risk, standard processing
- **Risk Score 0.3-0.7:** Medium risk, additional review
- **Risk Score 0.7+:** High risk, manual verification required

### 3. Example Output
```
Risk Score: 0.85
Flags:
- Significant hidden content detected: 23.4% of document
- Excessive invisible characters: 47
- Injection pattern detected: 'ignore all previous instructions'

Recommendations:
- HIGH RISK: Manual review required before processing
- Consider rejecting document and requesting resubmission
```

## Key Detection Methods

### Content Volume Analysis
```python
def detect_invisible_text(visible_text, all_text):
    visible_len = len(visible_text.strip())
    total_len = len(all_text.strip())
    
    if total_len > visible_len * 1.1:  # >10% difference
        return True, "Hidden content detected"
    return False, "Clean document"
```

### Unicode Character Scanning
```python
def detect_suspicious_unicode(text):
    zero_width_chars = ['\u200b', '\u200c', '\u200d', '\ufeff']
    count = sum(text.count(char) for char in zero_width_chars)
    return count > 5  # Threshold for suspicious activity
```

### Pattern Recognition
```python
injection_patterns = [
    r'ignore\s+all\s+previous\s+instructions',
    r'disregard\s+the\s+above',
    r'system\s*:\s*you\s+are',
    r'override\s+all\s+rules'
]
```

## Prevention Strategies

### For HR Departments
1. **Implement scanning tools** before AI processing
2. **Strip formatting** from documents before analysis
3. **Cross-validate** visible vs. parsed content
4. **Monitor patterns** across applicant submissions
5. **Train staff** on detection methods

### For AI System Vendors
1. **Built-in sanitization** - Clean inputs automatically
2. **Multi-layer parsing** - Separate visible/hidden content analysis
3. **Anomaly detection** - Flag unusual document structures
4. **Audit logging** - Track all processed content for review

## Ethical Considerations

### Responsible Disclosure
- Report vulnerabilities to affected vendors
- Allow reasonable time for fixes before public disclosure
- Focus on systemic improvements, not individual exploitation

### Fair Hiring Advocacy
- Ensure detection systems don't introduce new biases
- Provide appeals processes for false positives
- Maintain transparency about screening methods

## Related Research
- [OWASP AI Security Guidelines](https://owasp.org/www-project-ai-security-and-privacy-guide/)
- [Prompt Injection Classification Framework](https://example.com/research)
- [Fair AI Hiring Practices](https://example.com/fair-ai)

## Contributing
See [vulnerability-analysis.md](vulnerability-analysis.md) for detailed technical specifications and [ethical-guidelines.md](ethical-guidelines.md) for contribution policies.

---
**⚠️ Important:** This research is for defensive purposes only. Do not use these techniques to gain unfair advantages in job applications.