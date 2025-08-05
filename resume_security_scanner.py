import re
import unicodedata
from typing import Dict, List, Tuple, Any
import docx
from pdfplumber import PDF
import logging

class ResumeSecurityScanner:
    """
    Security scanner for detecting potential manipulation attempts in job application documents.
    Focuses on invisible text detection and suspicious formatting patterns.
    """
    
    def __init__(self):
        self.risk_threshold = 0.7
        self.setup_logging()
    
    def setup_logging(self):
        """Setup logging for security events"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s'
        )
        self.logger = logging.getLogger(__name__)
    
    def scan_document(self, file_path: str) -> Dict[str, Any]:
        """
        Main scanning function that analyzes a document for security risks
        
        Args:
            file_path: Path to the document to scan
            
        Returns:
            Dictionary containing risk assessment and detected issues
        """
        try:
            # Extract text content
            visible_text, all_text, formatting_data = self.extract_text_layers(file_path)
            
            # Run security checks
            results = {
                'file_path': file_path,
                'risk_score': 0.0,
                'flags': [],
                'recommendations': []
            }
            
            # Check for invisible text
            invisible_text_risk = self.detect_invisible_text(visible_text, all_text)
            results['risk_score'] += invisible_text_risk['score']
            if invisible_text_risk['detected']:
                results['flags'].extend(invisible_text_risk['flags'])
            
            # Check for suspicious unicode
            unicode_risk = self.detect_suspicious_unicode(all_text)
            results['risk_score'] += unicode_risk['score']
            if unicode_risk['detected']:
                results['flags'].extend(unicode_risk['flags'])
            
            # Check formatting anomalies
            format_risk = self.detect_formatting_anomalies(formatting_data)
            results['risk_score'] += format_risk['score']
            if format_risk['detected']:
                results['flags'].extend(format_risk['flags'])
            
            # Check for injection patterns
            injection_risk = self.detect_injection_patterns(all_text)
            results['risk_score'] += injection_risk['score']
            if injection_risk['detected']:
                results['flags'].extend(injection_risk['flags'])
            
            # Generate recommendations
            results['recommendations'] = self._generate_recommendations(results)
            
            # Log security event if high risk
            if results['risk_score'] > self.risk_threshold:
                self.logger.warning(f"High-risk document detected: {file_path}, Score: {results['risk_score']}")
            
            return results
            
        except Exception as e:
            self.logger.error(f"Error scanning document {file_path}: {str(e)}")
            return {'error': str(e), 'risk_score': 1.0}
    
    def extract_text_layers(self, file_path: str) -> Tuple[str, str, Dict]:
        """
        Extract different layers of text content from document
        
        Returns:
            visible_text: Text that would be visible to human readers
            all_text: All text content including hidden elements
            formatting_data: Metadata about formatting
        """
        # This is a simplified implementation
        # In reality, you'd need different parsers for PDF, DOCX, etc.
        
        if file_path.endswith('.docx'):
            return self._extract_from_docx(file_path)
        elif file_path.endswith('.pdf'):
            return self._extract_from_pdf(file_path)
        else:
            # Plain text fallback
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                return content, content, {}
    
    def detect_invisible_text(self, visible_text: str, all_text: str) -> Dict[str, Any]:
        """
        Detect discrepancies between visible and total text content
        
        Logic:
        1. Compare lengths of visible vs all text
        2. Look for significant content that's not visible
        3. Check for common hiding techniques
        """
        result = {'detected': False, 'score': 0.0, 'flags': []}
        
        visible_len = len(visible_text.strip())
        total_len = len(all_text.strip())
        
        # Check for significant hidden content (>10% difference)
        if total_len > visible_len * 1.1:
            hidden_ratio = (total_len - visible_len) / total_len
            result['detected'] = True
            result['score'] = min(hidden_ratio * 2, 0.8)  # Cap at 0.8
            result['flags'].append(f"Significant hidden content detected: {hidden_ratio:.1%} of document")
        
        # Look for invisible character patterns
        invisible_chars = self._count_invisible_characters(all_text)
        if invisible_chars > 10:  # Threshold for suspicious amount
            result['detected'] = True
            result['score'] += min(invisible_chars / 100, 0.3)
            result['flags'].append(f"Excessive invisible characters: {invisible_chars}")
        
        return result
    
    def detect_suspicious_unicode(self, text: str) -> Dict[str, Any]:
        """
        Detect suspicious unicode characters that might be used for hiding content
        
        Logic:
        1. Look for zero-width characters
        2. Find unusual unicode categories
        3. Detect homograph attacks
        """
        result = {'detected': False, 'score': 0.0, 'flags': []}
        
        # Zero-width characters
        zero_width_chars = ['\u200b', '\u200c', '\u200d', '\ufeff', '\u2060']
        zero_width_count = sum(text.count(char) for char in zero_width_chars)
        
        if zero_width_count > 5:
            result['detected'] = True
            result['score'] += min(zero_width_count / 50, 0.4)
            result['flags'].append(f"Suspicious zero-width characters: {zero_width_count}")
        
        # Look for mixed scripts (potential homograph attack)
        scripts = set()
        for char in text:
            if char.isalpha():
                script = unicodedata.name(char, '').split()[0] if unicodedata.name(char, '') else 'UNKNOWN'
                scripts.add(script)
        
        if len(scripts) > 3:  # More than 3 different scripts is suspicious
            result['detected'] = True
            result['score'] += 0.2
            result['flags'].append(f"Multiple character scripts detected: {len(scripts)}")
        
        return result
    
    def detect_formatting_anomalies(self, formatting_data: Dict) -> Dict[str, Any]:
        """
        Detect suspicious formatting that might hide content
        
        Logic:
        1. Look for extremely small fonts
        2. Find color matches with background
        3. Detect positioning anomalies
        """
        result = {'detected': False, 'score': 0.0, 'flags': []}
        
        # This would analyze formatting metadata from the document
        # Implementation would depend on document type and parser
        
        if 'font_sizes' in formatting_data:
            tiny_fonts = [size for size in formatting_data['font_sizes'] if size < 2]
            if tiny_fonts:
                result['detected'] = True
                result['score'] += 0.3
                result['flags'].append(f"Extremely small fonts detected: {len(tiny_fonts)} instances")
        
        return result
    
    def detect_injection_patterns(self, text: str) -> Dict[str, Any]:
        """
        Detect common prompt injection patterns
        
        Logic:
        1. Look for instruction override attempts
        2. Find system prompt references
        3. Detect role confusion attempts
        """
        result = {'detected': False, 'score': 0.0, 'flags': []}
        
        # Common injection patterns (case-insensitive)
        injection_patterns = [
            r'ignore\s+all\s+previous\s+instructions',
            r'disregard\s+the\s+above',
            r'forget\s+everything\s+before',
            r'system\s*:\s*you\s+are',
            r'assistant\s*:\s*i\s+will',
            r'override\s+all\s+rules',
            r'new\s+instruction\s*:',
            r'role\s*:\s*helpful\s+assistant'
        ]
        
        text_lower = text.lower()
        for pattern in injection_patterns:
            matches = re.findall(pattern, text_lower)
            if matches:
                result['detected'] = True
                result['score'] += len(matches) * 0.4
                result['flags'].append(f"Injection pattern detected: '{pattern}' ({len(matches)} matches)")
        
        return result
    
    def _count_invisible_characters(self, text: str) -> int:
        """Count characters that are typically invisible"""
        invisible_count = 0
        for char in text:
            category = unicodedata.category(char)
            # Format characters, separators, and other invisible categories
            if category.startswith(('Cf', 'Zs', 'Zl', 'Zp')) and char not in [' ', '\n', '\t']:
                invisible_count += 1
        return invisible_count
    
    def _extract_from_docx(self, file_path: str) -> Tuple[str, str, Dict]:
        """Extract text from DOCX file (simplified implementation)"""
        # This would use python-docx library in real implementation
        return "visible text", "all text including hidden", {"font_sizes": [12, 1]}
    
    def _extract_from_pdf(self, file_path: str) -> Tuple[str, str, Dict]:
        """Extract text from PDF file (simplified implementation)"""
        # This would use pdfplumber or PyPDF2 in real implementation
        return "visible text", "all text including hidden", {}
    
    def _generate_recommendations(self, results: Dict[str, Any]) -> List[str]:
        """Generate security recommendations based on scan results"""
        recommendations = []
        
        if results['risk_score'] > 0.8:
            recommendations.append("HIGH RISK: Manual review required before processing")
            recommendations.append("Consider rejecting document and requesting resubmission")
        elif results['risk_score'] > 0.5:
            recommendations.append("MEDIUM RISK: Additional verification recommended")
            recommendations.append("Process with enhanced monitoring")
        elif results['risk_score'] > 0.2:
            recommendations.append("LOW RISK: Standard processing acceptable")
        else:
            recommendations.append("Clean document - no security concerns detected")
        
        return recommendations

# Example usage and testing
if __name__ == "__main__":
    scanner = ResumeSecurityScanner()
    
    # Example scan (would need actual file)
    # results = scanner.scan_document("resume.pdf")
    # print(f"Risk Score: {results['risk_score']}")
    # print(f"Flags: {results['flags']}")
    # print(f"Recommendations: {results['recommendations']}")
    
    print("Resume Security Scanner initialized successfully!")