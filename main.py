"""
FastAPI Password Strength Analyzer API
Serves the trained ML models for password analysis

Install dependencies:
pip install fastapi uvicorn pydantic

Run the server:
uvicorn password_api:app --reload --host 0.0.0.0 --port 8000

API will be available at: http://localhost:8000
Interactive docs at: http://localhost:8000/docs
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Dict, List, Optional, Any
import pickle
from pathlib import Path
import string
import math
import secrets

# Import the necessary functions from the analyzer
# (You'll need these functions available or include them here)

# ============================================================================
# HELPER FUNCTIONS (copied from analyzer)
# ============================================================================

def calculate_entropy(password):
    """Calculate Shannon entropy of password"""
    if len(password) == 0:
        return 0
    probs = [password.count(c) / len(password) for c in set(password)]
    return round(-sum(p * math.log2(p) for p in probs), 2)

def practical_entropy(password):
    """Calculate practical entropy based on character set size"""
    length = len(password)
    charset = 0
    if any(c.islower() for c in password): charset += 26
    if any(c.isupper() for c in password): charset += 26
    if any(c.isdigit() for c in password): charset += 10
    if any(c in string.punctuation for c in password): charset += 32
    if any(c.isspace() for c in password): charset += 1

    if charset == 0: return 0
    entropy = length * math.log2(charset)
    return round(entropy, 2)

def detect_keyboard_walks(password):
    """Detect keyboard walk patterns"""
    keyboard_rows = [
        'qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890',
        'qazwsxedcrfvtgbyhnujmikolp'
    ]

    patterns = []
    pw_lower = password.lower()

    for row in keyboard_rows:
        for i in range(len(row) - 2):
            pattern = row[i:i+3]
            if pattern in pw_lower:
                patterns.append(pattern)

    return patterns

def detect_repeated_chars(password):
    """Detect repeated character sequences"""
    repeats = []
    i = 0
    while i < len(password):
        j = i + 1
        while j < len(password) and password[j] == password[i]:
            j += 1
        if j - i >= 3:
            repeats.append(password[i] * (j - i))
        i = j if j > i + 1 else i + 1
    return repeats

def detect_sequential_numbers(password):
    """Detect sequential number patterns"""
    sequences = []
    digits = ''.join(c for c in password if c.isdigit())

    for i in range(len(digits) - 2):
        if len(digits[i:i+3]) == 3:
            nums = [int(digits[i]), int(digits[i+1]), int(digits[i+2])]
            if nums[1] == nums[0] + 1 and nums[2] == nums[1] + 1:
                sequences.append(digits[i:i+3] + ' (ascending)')
            elif nums[1] == nums[0] - 1 and nums[2] == nums[1] - 1:
                sequences.append(digits[i:i+3] + ' (descending)')

    return sequences

def detect_leetspeak(password):
    """Detect and reverse l33t speak substitutions"""
    leet_map = {
        '@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i',
        '0': 'o', '5': 's', '7': 't', '$': 's'
    }

    original = password.lower()
    decoded = original
    substitutions = []

    for leet, normal in leet_map.items():
        if leet in original:
            decoded = decoded.replace(leet, normal)
            substitutions.append(f"{leet}→{normal}")

    if substitutions:
        return decoded, substitutions
    return None, []

COMMON_WORDS = {
    'password', 'admin', 'user', 'login', 'welcome', 'hello', 'master',
    'dragon', 'monkey', 'letmein', 'football', 'baseball', 'soccer',
    'iloveyou', 'trustno1', 'starwars', 'pokemon', 'shadow', 'sunshine',
    'princess', 'computer', 'internet', 'qwerty', 'asdfgh', 'zxcvbn'
}

def detect_dictionary_words(password):
    """Detect common dictionary words in password"""
    pw_lower = password.lower()
    found_words = []

    if pw_lower in COMMON_WORDS:
        found_words.append(pw_lower)

    for word in COMMON_WORDS:
        if len(word) >= 4 and word in pw_lower and word != pw_lower:
            found_words.append(word)

    return sorted(set(found_words), key=len, reverse=True)

def estimate_crack_time(password):
    """Estimate time to crack password"""
    charset_size = 0
    if any(c.islower() for c in password): charset_size += 26
    if any(c.isupper() for c in password): charset_size += 26
    if any(c.isdigit() for c in password): charset_size += 10
    if any(c in string.punctuation for c in password): charset_size += 32
    if any(c.isspace() for c in password): charset_size += 1

    length = len(password)

    if charset_size == 0:
        return {"error": "Unable to estimate"}

    combinations = charset_size ** length

    attacks = {
        "online_throttled": 1000,
        "online_fast": 1_000_000,
        "offline_gpu": 100_000_000_000,
        "offline_super": 1_000_000_000_000
    }

    results = {}
    for attack_name, speed in attacks.items():
        seconds = combinations / (speed * 2)
        results[attack_name] = format_time_duration(seconds)

    return results

def format_time_duration(seconds):
    """Format seconds into human-readable duration"""
    if seconds < 1:
        return "Instant"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    elif seconds < 3600:
        return f"{seconds/60:.1f} minutes"
    elif seconds < 86400:
        return f"{seconds/3600:.1f} hours"
    elif seconds < 31536000:
        return f"{seconds/86400:.1f} days"
    elif seconds < 31536000 * 100:
        return f"{seconds/31536000:.1f} years"
    elif seconds < 31536000 * 1000000:
        return f"{seconds/(31536000*1000):.1f} thousand years"
    elif seconds < 31536000 * 1000000000:
        return f"{seconds/(31536000*1000000):.1f} million years"
    else:
        return f"{seconds/(31536000*1000000000):.1f} billion years"

class PasswordGenerator:
    """Generate strong, secure passwords"""

    @staticmethod
    def generate(length=16, include_uppercase=True, include_lowercase=True,
                 include_digits=True, include_symbols=True,
                 exclude_ambiguous=False):
        """Generate a cryptographically secure password"""

        if not any([include_uppercase, include_lowercase, include_digits, include_symbols]):
            raise ValueError("At least one character type must be included")

        charset = ''

        lowercase = 'abcdefghijklmnopqrstuvwxyz'
        uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
        digits = '0123456789'
        symbols = '!@#$%^&*()_+-=[]{}|;:,.<>?'

        if exclude_ambiguous:
            lowercase = lowercase.replace('l', '')
            uppercase = uppercase.replace('O', '').replace('I', '')
            digits = digits.replace('0', '').replace('1', '')
            symbols = symbols.replace('|', '')

        required_chars = []
        if include_lowercase:
            charset += lowercase
            required_chars.append(secrets.choice(lowercase))
        if include_uppercase:
            charset += uppercase
            required_chars.append(secrets.choice(uppercase))
        if include_digits:
            charset += digits
            required_chars.append(secrets.choice(digits))
        if include_symbols:
            charset += symbols
            required_chars.append(secrets.choice(symbols))

        password = required_chars.copy()
        password += [secrets.choice(charset) for _ in range(length - len(required_chars))]
        secrets.SystemRandom().shuffle(password)

        return ''.join(password)

    @staticmethod
    def generate_passphrase(num_words=4, separator='-'):
        """Generate a memorable passphrase"""
        wordlist = [
            'correct', 'horse', 'battery', 'staple', 'purple', 'monkey',
            'dragon', 'coffee', 'planet', 'beach', 'mountain', 'river',
            'forest', 'ocean', 'thunder', 'lightning', 'rainbow', 'sunset',
            'galaxy', 'comet', 'nebula', 'crystal', 'diamond', 'castle'
        ]

        words = [secrets.choice(wordlist).capitalize() for _ in range(num_words)]
        words.append(str(secrets.randbelow(9999)))

        return separator.join(words)

# ============================================================================
# FASTAPI APPLICATION
# ============================================================================

app = FastAPI(
    title="Password Strength Analyzer API",
    description="AI-powered password analysis with multiple ML models",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load models on startup
analyzer = None
MODEL_DIR = "password_models"

class SimpleAnalyzer:
    """Lightweight analyzer for API - doesn't need full training class"""
    def __init__(self):
        self.models = {}
        self.results = {}
        self.label_map = {"Weak": 0, "Medium": 1, "Strong": 2}
        self.inv_label_map = {0: "Weak", 1: "Medium", 2: "Strong"}
        self.breach_lookup = {}

    def predict_all(self, password):
        """Get predictions from all models"""
        import pandas as pd

        # Extract features (same as in analyzer)
        features = {
            "length": len(password),
            "digits": sum(c.isdigit() for c in password),
            "upper": sum(c.isupper() for c in password),
            "lower": sum(c.islower() for c in password),
            "symbols": sum(c in string.punctuation for c in password),
            "spaces": int(" " in password),
            "repeats": int(len(set(password)) < len(password)),
            "entropy": calculate_entropy(password),
            "unique_ratio": len(set(password)) / len(password) if len(password) > 0 else 0
        }

        features_df = pd.DataFrame([features])

        predictions = {}
        for name, model in self.models.items():
            pred = model.predict(features_df)[0]
            predictions[name] = self.inv_label_map[pred]
        return predictions

    def check_breach(self, password):
        """Check breach database"""
        if password in self.breach_lookup:
            return True, self.breach_lookup[password]
        return False, 0

@app.on_event("startup")
async def load_models():
    """Load trained models on server startup"""
    global analyzer
    try:
        model_path = Path(MODEL_DIR)

        # Try loading complete analyzer first
        complete_file = model_path / 'complete_analyzer.pkl'
        if complete_file.exists():
            try:
                with open(complete_file, 'rb') as f:
                    analyzer = pickle.load(f)
                print(f"✅ Loaded complete analyzer from {MODEL_DIR}/")
                print(f"✅ Models available: {list(analyzer.models.keys())}")
                print(f"✅ Breach database: {len(analyzer.breach_lookup):,} passwords")
                return
            except Exception as e:
                print(f"⚠️  Could not load complete analyzer: {e}")
                print(f"⚠️  Trying to load individual model files...")

        # Load individual components
        analyzer = SimpleAnalyzer()

        # Load metadata
        metadata_file = model_path / 'metadata.pkl'
        if metadata_file.exists():
            with open(metadata_file, 'rb') as f:
                metadata = pickle.load(f)
            analyzer.results = metadata.get('results', {})
            analyzer.label_map = metadata.get('label_map', analyzer.label_map)
            analyzer.inv_label_map = metadata.get('inv_label_map', analyzer.inv_label_map)
            analyzer.breach_lookup = metadata.get('breach_lookup', {})
            print(f"✅ Loaded metadata")
            print(f"✅ Breach database: {len(analyzer.breach_lookup):,} passwords")

        # Load individual models
        model_files = list(model_path.glob('*_model.pkl'))
        if not model_files:
            print(f"⚠️  Warning: No model files found at {MODEL_DIR}/")
            print(f"⚠️  Please train models first by running the analyzer script")
            return

        for model_file in model_files:
            try:
                model_name = model_file.stem.replace('_model', '').replace('_', ' ').title()
                with open(model_file, 'rb') as f:
                    analyzer.models[model_name] = pickle.load(f)
                print(f"✅ Loaded {model_name}")
            except Exception as e:
                print(f"⚠️  Could not load {model_file.name}: {e}")

        if analyzer.models:
            print(f"✅ Loaded {len(analyzer.models)} models successfully")
        else:
            print(f"❌ No models loaded!")

    except Exception as e:
        print(f"❌ Error loading models: {e}")
        import traceback
        traceback.print_exc()

# ============================================================================
# PYDANTIC MODELS
# ============================================================================

class PasswordAnalyzeRequest(BaseModel):
    password: str = Field(..., min_length=1, description="Password to analyze")

class PasswordGenerateRequest(BaseModel):
    length: int = Field(16, ge=8, le=128, description="Password length")
    include_uppercase: bool = Field(True, description="Include uppercase letters")
    include_lowercase: bool = Field(True, description="Include lowercase letters")
    include_digits: bool = Field(True, description="Include digits")
    include_symbols: bool = Field(True, description="Include special symbols")
    exclude_ambiguous: bool = Field(False, description="Exclude ambiguous characters")
    count: int = Field(1, ge=1, le=10, description="Number of passwords to generate")

class PassphraseRequest(BaseModel):
    num_words: int = Field(4, ge=2, le=8, description="Number of words")
    separator: str = Field("-", description="Word separator")
    count: int = Field(1, ge=1, le=10, description="Number of passphrases")

class PasswordAnalyzeResponse(BaseModel):
    password: str
    length: int
    predictions: Dict[str, str]
    consensus: str
    agreement_percentage: float
    metrics: Dict[str, float]
    composition: Dict[str, int]
    crack_time: Dict[str, str]
    patterns: List[str]
    dictionary_words: List[str]
    suggestions: List[str]
    warnings: List[str]
    is_breached: bool
    breach_count: int

class PasswordGenerateResponse(BaseModel):
    passwords: List[str]
    metadata: List[Dict[str, Any]]

class HealthResponse(BaseModel):
    status: str
    models_loaded: bool
    available_models: List[str]
    breach_database_size: int

# ============================================================================
# API ENDPOINTS
# ============================================================================

@app.get("/", response_model=Dict[str, str])
async def root():
    """Root endpoint"""
    return {
        "message": "Password Strength Analyzer API",
        "docs": "/docs",
        "health": "/health"
    }

@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Check API health and model status"""
    if analyzer is None:
        return {
            "status": "unhealthy",
            "models_loaded": False,
            "available_models": [],
            "breach_database_size": 0
        }

    return {
        "status": "healthy",
        "models_loaded": True,
        "available_models": list(analyzer.models.keys()),
        "breach_database_size": len(analyzer.breach_lookup)
    }

@app.post("/analyze", response_model=PasswordAnalyzeResponse)
async def analyze_password(request: PasswordAnalyzeRequest):
    """Analyze password strength with all ML models"""
    if analyzer is None:
        raise HTTPException(status_code=503, detail="Models not loaded")

    password = request.password

    # Get predictions from all models
    predictions = analyzer.predict_all(password)

    # Calculate consensus
    pred_values = list(predictions.values())
    consensus = max(set(pred_values), key=pred_values.count)
    agreement = pred_values.count(consensus) / len(pred_values) * 100

    # Calculate metrics
    entropy_shannon = calculate_entropy(password)
    entropy_practical = practical_entropy(password)

    # Composition
    composition = {
        "lowercase": sum(c.islower() for c in password),
        "uppercase": sum(c.isupper() for c in password),
        "digits": sum(c.isdigit() for c in password),
        "symbols": sum(c in string.punctuation for c in password),
        "spaces": sum(c.isspace() for c in password),
        "unique": len(set(password))
    }

    # Crack time estimation
    crack_time = estimate_crack_time(password)

    # Pattern detection
    patterns = []
    kb_walks = detect_keyboard_walks(password)
    if kb_walks:
        patterns.append(f"Keyboard walks: {', '.join(kb_walks)}")

    repeats = detect_repeated_chars(password)
    if repeats:
        patterns.append(f"Repeated sequences: {', '.join(repeats)}")

    sequences = detect_sequential_numbers(password)
    if sequences:
        patterns.append(f"Sequential numbers: {', '.join(sequences)}")

    decoded, subs = detect_leetspeak(password)
    if subs:
        patterns.append(f"L33t speak: {', '.join(subs)} → '{decoded}'")

    # Dictionary words
    dict_words = detect_dictionary_words(password)

    # Breach check
    is_breached, breach_count = analyzer.check_breach(password)

    # Generate suggestions
    suggestions = []
    warnings = []

    if len(password) < 8:
        suggestions.append("CRITICAL: Minimum 8 characters required")
    elif len(password) < 12:
        suggestions.append("Increase length to 12+ characters")

    if not any(c.islower() for c in password):
        suggestions.append("Add lowercase letters")
    if not any(c.isupper() for c in password):
        suggestions.append("Add uppercase letters")
    if not any(c.isdigit() for c in password):
        suggestions.append("Add numbers")
    if not any(c in string.punctuation for c in password):
        suggestions.append("Add special symbols")

    if patterns:
        warnings.extend(patterns)

    if dict_words:
        warnings.append(f"Contains dictionary words: {', '.join(dict_words[:3])}")

    if is_breached:
        warnings.append(f"CRITICAL: Found in {breach_count:,} data breaches!")

    return {
        "password": password,
        "length": len(password),
        "predictions": predictions,
        "consensus": consensus,
        "agreement_percentage": agreement,
        "metrics": {
            "shannon_entropy": entropy_shannon,
            "practical_entropy": entropy_practical
        },
        "composition": composition,
        "crack_time": crack_time,
        "patterns": patterns,
        "dictionary_words": dict_words,
        "suggestions": suggestions,
        "warnings": warnings,
        "is_breached": is_breached,
        "breach_count": breach_count
    }

@app.post("/generate", response_model=PasswordGenerateResponse)
async def generate_passwords(request: PasswordGenerateRequest):
    """Generate strong passwords"""
    passwords = []
    metadata = []

    for _ in range(request.count):
        pwd = PasswordGenerator.generate(
            length=request.length,
            include_uppercase=request.include_uppercase,
            include_lowercase=request.include_lowercase,
            include_digits=request.include_digits,
            include_symbols=request.include_symbols,
            exclude_ambiguous=request.exclude_ambiguous
        )
        passwords.append(pwd)

        # Calculate metrics for generated password
        entropy = practical_entropy(pwd)
        crack_time = estimate_crack_time(pwd)

        metadata.append({
            "length": len(pwd),
            "entropy": entropy,
            "crack_time_gpu": crack_time.get("offline_gpu", "N/A")
        })

    return {
        "passwords": passwords,
        "metadata": metadata
    }

@app.post("/generate/passphrase", response_model=PasswordGenerateResponse)
async def generate_passphrases(request: PassphraseRequest):
    """Generate memorable passphrases"""
    passwords = []
    metadata = []

    for _ in range(request.count):
        phrase = PasswordGenerator.generate_passphrase(
            num_words=request.num_words,
            separator=request.separator
        )
        passwords.append(phrase)

        entropy = practical_entropy(phrase)
        crack_time = estimate_crack_time(phrase)

        metadata.append({
            "length": len(phrase),
            "entropy": entropy,
            "crack_time_gpu": crack_time.get("offline_gpu", "N/A")
        })

    return {
        "passwords": passwords,
        "metadata": metadata
    }

@app.get("/models", response_model=Dict[str, Any])
async def get_models_info():
    """Get information about loaded models"""
    if analyzer is None:
        raise HTTPException(status_code=503, detail="Models not loaded")

    return {
        "models": list(analyzer.models.keys()),
        "results": analyzer.results,
        "breach_database_size": len(analyzer.breach_lookup)
    }

# ============================================================================
# RUN SERVER
# ============================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)