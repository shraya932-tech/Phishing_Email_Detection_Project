import sys
import os

# Add project root to sys.path
sys.path.append(os.getcwd())

try:
    from app import app
    print("App imported successfully.")
    
    # Check routes
    routes = [rule.rule for rule in app.url_map.iter_rules()]
    print("Registered Routes:")
    for r in sorted(routes):
        print(f" - {r}")

    required_routes = ['/predict', '/predict_v2', '/predict_v3', '/predict_v4']
    missing = [r for r in required_routes if r not in routes]
    
    if missing:
        print(f"ERROR: Missing routes: {missing}")
        sys.exit(1)
    else:
        print("SUCCESS: All duplicate predict functions resolved and routes registered.")
        sys.exit(0)

except Exception as e:
    print(f"ERROR: App failed to start: {e}")
    sys.exit(1)
