# 🚀 Password Analyzer API - Setup & Usage Guide

## 📦 Installation

### 1. Install Dependencies
```bash
pip install fastapi uvicorn pydantic requests
```

### 2. Train and Save Models
Run your main analyzer script first to train and save models:
```bash
python password_analyzer.py
```

This will create a `password_models/` directory with:
- `complete_analyzer.pkl` - Full analyzer with all models
- `xgboost_model.pkl` - Individual XGBoost model
- `random_forest_model.pkl` - Individual Random Forest model
- `metadata.pkl` - Breach database and settings

## 🎯 Running the API

### Start the Server
```bash
# Option 1: Direct run
python password_api.py

# Option 2: Using uvicorn
uvicorn password_api:app --reload --host 0.0.0.0 --port 8000

# Option 3: Production with workers
uvicorn password_api:app --host 0.0.0.0 --port 8000 --workers 4
```

### Server Info
- **API URL**: http://localhost:8000
- **Interactive Docs**: http://localhost:8000/docs (Swagger UI)
- **Alternative Docs**: http://localhost:8000/redoc

## 📚 API Endpoints

### 1. Health Check
```bash
GET /health
```

**Response:**
```json
{
  "status": "healthy",
  "models_loaded": true,
  "available_models": ["XGBoost", "Random Forest", "LightGBM", "Neural Network", "Logistic Regression"],
  "breach_database_size": 684411
}
```

### 2. Analyze Password
```bash
POST /analyze
```

**Request Body:**
```json
{
  "password": "MyP@ssw0rd123"
}
```

**Response:**
```json
{
  "password": "MyP@ssw0rd123",
  "length": 13,
  "predictions": {
    "XGBoost": "Medium",
    "Random Forest": "Medium",
    "Neural Network": "Medium"
  },
  "consensus": "Medium",
  "agreement_percentage": 100.0,
  "metrics": {
    "shannon_entropy": 3.54,
    "practical_entropy": 76.83
  },
  "composition": {
    "lowercase": 7,
    "uppercase": 2,
    "digits": 3,
    "symbols": 1,
    "unique": 12
  },
  "crack_time": {
    "online_throttled": "2.4 years",
    "online_fast": "21.3 hours",
    "offline_gpu": "1.3 seconds",
    "offline_super": "Instant"
  },
  "patterns": [
    "Sequential numbers: 123 (ascending)"
  ],
  "dictionary_words": ["password"],
  "suggestions": [
    "Increase length to 16+ characters"
  ],
  "warnings": [
    "Sequential numbers: 123 (ascending)",
    "Contains dictionary words: password"
  ],
  "is_breached": false,
  "breach_count": 0
}
```

### 3. Generate Passwords
```bash
POST /generate
```

**Request Body:**
```json
{
  "length": 16,
  "include_uppercase": true,
  "include_lowercase": true,
  "include_digits": true,
  "include_symbols": true,
  "exclude_ambiguous": false,
  "count": 5
}
```

**Response:**
```json
{
  "passwords": [
    "kT9$mN2&pQ7@wL3x",
    "vR5#hG8!dF4*sA6j",
    "zX1@bC7&nM3$qW9k"
  ],
  "metadata": [
    {
      "length": 16,
      "entropy": 95.2,
      "crack_time_gpu": "47.3 years"
    }
  ]
}
```

### 4. Generate Passphrases
```bash
POST /generate/passphrase
```

**Request Body:**
```json
{
  "num_words": 4,
  "separator": "-",
  "count": 3
}
```

**Response:**
```json
{
  "passwords": [
    "Correct-Horse-Battery-Staple-7342",
    "Dragon-Mountain-Thunder-Galaxy-1856",
    "Ocean-Rainbow-Crystal-Forest-9234"
  ],
  "metadata": [...]
}
```

### 5. Get Models Info
```bash
GET /models
```

**Response:**
```json
{
  "models": ["XGBoost", "Random Forest", "LightGBM", "Neural Network", "Logistic Regression"],
  "results": {
    "XGBoost": {"accuracy": 0.9823, "time": 4.52},
    "Random Forest": {"accuracy": 0.9789, "time": 3.21}
  },
  "breach_database_size": 684411
}
```

## 🔧 Using with Python

### Example 1: Analyze Password
```python
import requests

response = requests.post(
    "http://localhost:8000/analyze",
    json={"password": "MySecureP@ss123!"}
)

data = response.json()
print(f"Consensus: {data['consensus']}")
print(f"Crack Time: {data['crack_time']['offline_gpu']}")
```

### Example 2: Generate Passwords
```python
import requests

response = requests.post(
    "http://localhost:8000/generate",
    json={
        "length": 20,
        "count": 10,
        "exclude_ambiguous": True
    }
)

passwords = response.json()["passwords"]
for pwd in passwords:
    print(pwd)
```

## 🌐 Using with cURL

### Analyze Password
```bash
curl -X POST "http://localhost:8000/analyze" \
  -H "Content-Type: application/json" \
  -d '{"password":"MyP@ssw0rd123"}'
```

### Generate Passwords
```bash
curl -X POST "http://localhost:8000/generate" \
  -H "Content-Type: application/json" \
  -d '{"length":16,"count":5}'
```

## 🔥 Using with JavaScript/Fetch

```javascript
// Analyze password
const analyzePassword = async (password) => {
  const response = await fetch('http://localhost:8000/analyze', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({password})
  });
  
  const data = await response.json();
  console.log(`Strength: ${data.consensus}`);
  console.log(`Crack Time: ${data.crack_time.offline_gpu}`);
};

// Generate passwords
const generatePasswords = async () => {
  const response = await fetch('http://localhost:8000/generate', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      length: 16,
      count: 5,
      exclude_ambiguous: true
    })
  });
  
  const data = await response.json();
  return data.passwords;
};
```

## 🐳 Docker Deployment (Optional)

### Dockerfile
```dockerfile
FROM python:3.10-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY password_api.py .
COPY password_models/ ./password_models/

EXPOSE 8000

CMD ["uvicorn", "password_api:app", "--host", "0.0.0.0", "--port", "8000"]
```

### Build & Run
```bash
docker build -t password-analyzer-api .
docker run -p 8000:8000 password-analyzer-api
```

## 📊 Testing

Run the test client:
```bash
python test_api.py
```

Or visit the interactive docs at http://localhost:8000/docs to test all endpoints in your browser!

## ⚡ Performance Tips

1. **Use Workers**: For production, run with multiple workers:
   ```bash
   uvicorn password_api:app --workers 4 --host 0.0.0.0 --port 8000
   ```

2. **Cache Models**: Models are loaded once on startup and reused for all requests

3. **Async Support**: All endpoints support async processing

4. **Rate Limiting**: Consider adding rate limiting for production:
   ```bash
   pip install slowapi
   ```

## 🔒 Security Considerations

1. **HTTPS**: Use HTTPS in production (not HTTP)
2. **API Keys**: Add authentication for production use
3. **Rate Limiting**: Implement rate limiting to prevent abuse
4. **Input Validation**: Already handled by Pydantic models
5. **CORS**: Configure CORS properly for your domain

## 📈 Monitoring

Monitor API health:
```bash
# Check if API is running
curl http://localhost:8000/health

# Monitor logs
tail -f api.log
```

## 🆘 Troubleshooting

### Models Not Loading
```
Error: Models not found at password_models/
```
**Solution**: Train models first by running `python password_analyzer.py`

### Port Already in Use
```
Error: [Errno 48] Address already in use
```
**Solution**: Change port or kill existing process:
```bash
lsof -ti:8000 | xargs kill -9
```

### Import Errors
```
ModuleNotFoundError: No module named 'fastapi'
```
**Solution**: Install dependencies:
```bash
pip install fastapi uvicorn pydantic
```

## 📝 Notes

- Models are loaded once at startup for performance
- Breach database contains 684K+ passwords from real breaches
- All password generation uses cryptographically secure randomness
- API returns detailed analysis from 5 different ML models

Happy analyzing! 🔐