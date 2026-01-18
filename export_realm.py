import json
import keycloak

def main():
    token = keycloak.get_admin_token()
    realm_config = keycloak.export_realm(token)
    with open('realm_config.json', 'w') as f:
        json.dump(realm_config, f, indent=4)
    print("Realm configuration exported to realm_config.json")

if __name__ == "__main__":
    main()