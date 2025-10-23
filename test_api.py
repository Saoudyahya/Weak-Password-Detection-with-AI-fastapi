"""
Test client for Password Analyzer API
Usage: python test_api.py
"""

import requests
import json

# API base URL
BASE_URL = "http://localhost:8000"


def test_health():
    """Test health endpoint"""
    print("🏥 Testing Health Check...")
    response = requests.get(f"{BASE_URL}/health")
    print(f"Status: {response.status_code}")
    print(json.dumps(response.json(), indent=2))
    print()


def test_analyze(password):
    """Test password analysis"""
    print(f"🔐 Analyzing: {password}")
    print("=" * 70)

    response = requests.post(
        f"{BASE_URL}/analyze",
        json={"password": password}
    )

    if response.status_code == 200:
        data = response.json()

        print(f"\n📝 Password: {data['password']} (Length: {data['length']})")

        print(f"\n🤖 Predictions:")
        for model, prediction in data['predictions'].items():
            emoji = "✅" if prediction == "Strong" else "⚠️" if prediction == "Medium" else "❌"
            print(f"   {emoji} {model:<20} → {prediction}")

        print(f"\n📊 Consensus: {data['consensus']} ({data['agreement_percentage']:.0f}% agreement)")

        print(f"\n📏 Metrics:")
        print(f"   Shannon Entropy: {data['metrics']['shannon_entropy']:.2f} bits")
        print(f"   Practical Entropy: {data['metrics']['practical_entropy']:.2f} bits")

        print(f"\n⏱️  Crack Time (Offline GPU): {data['crack_time']['offline_gpu']}")

        if data['patterns']:
            print(f"\n⚠️  Pattern Warnings:")
            for pattern in data['patterns']:
                print(f"   {pattern}")

        if data['dictionary_words']:
            print(f"\n📖 Dictionary Words: {', '.join(data['dictionary_words'])}")

        if data['is_breached']:
            print(f"\n🚨 BREACHED: Found in {data['breach_count']:,} data breaches!")

        if data['suggestions']:
            print(f"\n💡 Suggestions:")
            for suggestion in data['suggestions']:
                print(f"   {suggestion}")

        print("\n" + "=" * 70)
    else:
        print(f"❌ Error: {response.status_code}")
        print(response.text)

    print()


def test_generate():
    """Test password generation"""
    print("🎲 Generating Passwords...")
    print("=" * 70)

    response = requests.post(
        f"{BASE_URL}/generate",
        json={
            "length": 16,
            "count": 5,
            "include_uppercase": True,
            "include_lowercase": True,
            "include_digits": True,
            "include_symbols": True,
            "exclude_ambiguous": False
        }
    )

    if response.status_code == 200:
        data = response.json()
        for i, (pwd, meta) in enumerate(zip(data['passwords'], data['metadata']), 1):
            print(f"\n{i}. {pwd}")
            print(f"   Length: {meta['length']} | Entropy: {meta['entropy']:.1f} bits")
            print(f"   Crack Time: {meta['crack_time_gpu']}")
    else:
        print(f"❌ Error: {response.status_code}")
        print(response.text)

    print("\n" + "=" * 70 + "\n")


def test_passphrase():
    """Test passphrase generation"""
    print("📝 Generating Passphrases...")
    print("=" * 70)

    response = requests.post(
        f"{BASE_URL}/generate/passphrase",
        json={
            "num_words": 4,
            "separator": "-",
            "count": 5
        }
    )

    if response.status_code == 200:
        data = response.json()
        for i, (phrase, meta) in enumerate(zip(data['passwords'], data['metadata']), 1):
            print(f"\n{i}. {phrase}")
            print(f"   Length: {meta['length']} | Entropy: {meta['entropy']:.1f} bits")
            print(f"   Crack Time: {meta['crack_time_gpu']}")
    else:
        print(f"❌ Error: {response.status_code}")
        print(response.text)

    print("\n" + "=" * 70 + "\n")


def test_models_info():
    """Test models info endpoint"""
    print("ℹ️  Getting Models Info...")
    response = requests.get(f"{BASE_URL}/models")
    print(json.dumps(response.json(), indent=2))
    print()


if __name__ == "__main__":
    print("🚀 Testing Password Analyzer API")
    print("=" * 70 + "\n")

    # Test health
    test_health()

    # Test password analysis
    test_passwords = [
        "password123",
        "P@ssw0rd!2024",
        "MyS3cur3#P@ss2024!",
        "Tr0ub4dor&3#X"
    ]

    for pwd in test_passwords:
        test_analyze(pwd)

    # Test generation
    test_generate()

    # Test passphrase
    test_passphrase()

    # Test models info
    test_models_info()

    print("✅ All tests completed!")