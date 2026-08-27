import os
import sys
from datetime import date, datetime, timezone

from dotenv import load_dotenv
from eth_account import Account
from web3 import Web3

AMOY_EXPLORER_TX_URL = "https://amoy.polygonscan.com/tx/"
AMOY_EXPLORER_ADDRESS_URL = "https://amoy.polygonscan.com/address/"

EVIDENCE_ANCHOR_ABI = [
    {
        "inputs": [
            {"internalType": "uint256", "name": "day", "type": "uint256"},
            {"internalType": "bytes32", "name": "root", "type": "bytes32"},
        ],
        "name": "anchor",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "uint256", "name": "day", "type": "uint256"}],
        "name": "getRoot",
        "outputs": [{"internalType": "bytes32", "name": "", "type": "bytes32"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "uint256", "name": "day", "type": "uint256"}],
        "name": "isAnchored",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [],
        "name": "owner",
        "outputs": [{"internalType": "address", "name": "", "type": "address"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "uint256", "name": "day", "type": "uint256"},
            {"indexed": False, "internalType": "bytes32", "name": "root", "type": "bytes32"},
            {"indexed": False, "internalType": "uint256", "name": "timestamp", "type": "uint256"},
        ],
        "name": "RootAnchored",
        "type": "event",
    },
]

REQUIRED_ENVIRONMENT_VARIABLES = [
    "POLYGON_RPC_URL",
    "POLYGON_PRIVATE_KEY",
    "POLYGON_CHAIN_ID",
    "EVIDENCE_CONTRACT_ADDRESS",
]

_cached_config = None


def get_config():
    global _cached_config
    if _cached_config is not None:
        return _cached_config

    load_dotenv()

    missing_variables = []
    config = {}
    for variable_name in REQUIRED_ENVIRONMENT_VARIABLES:
        value = os.environ.get(variable_name)
        if value is None or value.strip() == "":
            missing_variables.append(variable_name)
        else:
            config[variable_name] = value.strip()

    if len(missing_variables) > 0:
        print("Missing required environment variables in .env:")
        for variable_name in missing_variables:
            print("  -", variable_name)
        print("Fill these in before running anchor.py. See BLOCKCHAIN_SETUP.md.")
        sys.exit(1)

    try:
        config["POLYGON_CHAIN_ID"] = int(config["POLYGON_CHAIN_ID"])
    except ValueError:
        print("POLYGON_CHAIN_ID in .env is not a number:", config["POLYGON_CHAIN_ID"])
        sys.exit(1)

    _cached_config = config
    return config


def connect():
    config = get_config()
    web3 = Web3(Web3.HTTPProvider(config["POLYGON_RPC_URL"]))

    try:
        is_connected = web3.is_connected()
    except Exception as error:
        print("Could not reach the RPC endpoint at", config["POLYGON_RPC_URL"])
        print("Check your internet connection and that the Alchemy URL is correct.")
        print("Underlying error:", error)
        sys.exit(1)

    if not is_connected:
        print("Could not reach the RPC endpoint at", config["POLYGON_RPC_URL"])
        sys.exit(1)

    actual_chain_id = web3.eth.chain_id
    expected_chain_id = config["POLYGON_CHAIN_ID"]
    if actual_chain_id != expected_chain_id:
        print(
            "Chain ID mismatch: the RPC node reports chain id", actual_chain_id,
            "but POLYGON_CHAIN_ID in .env is", expected_chain_id,
        )
        print("Refusing to continue — this could mean you are pointed at the wrong network.")
        sys.exit(1)

    return web3


def get_contract(web3):
    config = get_config()

    try:
        contract_address = Web3.to_checksum_address(config["EVIDENCE_CONTRACT_ADDRESS"])
    except ValueError:
        print(
            "EVIDENCE_CONTRACT_ADDRESS in .env is not a valid Ethereum address:",
            config["EVIDENCE_CONTRACT_ADDRESS"],
        )
        print("It should be a 0x-prefixed, 40 hex character address copied from Remix.")
        sys.exit(1)

    contract = web3.eth.contract(address=contract_address, abi=EVIDENCE_ANCHOR_ABI)
    return contract


def get_account():
    config = get_config()
    account = Account.from_key(config["POLYGON_PRIVATE_KEY"])
    return account


def day_number(date_object):
    epoch = date(1970, 1, 1)
    delta = date_object - epoch
    return delta.days


def normalise_root_hex(root_hex):
    cleaned = root_hex.strip()
    if cleaned.startswith("0x") or cleaned.startswith("0X"):
        cleaned = cleaned[2:]
    return cleaned.lower()


def check_balance():
    web3 = connect()
    account = get_account()
    balance_wei = web3.eth.get_balance(account.address)
    balance_pol = float(web3.from_wei(balance_wei, "ether"))

    if balance_pol < 0.01:
        print(
            "WARNING: wallet balance is", balance_pol,
            "POL. Anchoring will start failing once this reaches zero.",
            "Get more from the Amoy faucet.",
        )

    return balance_pol


def submit_root(day, root_hex):
    cleaned_root_hex = normalise_root_hex(root_hex)

    if len(cleaned_root_hex) != 64:
        return {
            "success": False,
            "message": "root_hex must be exactly 64 hex characters (32 bytes), got "
            + str(len(cleaned_root_hex)),
        }

    try:
        root_bytes = bytes.fromhex(cleaned_root_hex)
    except ValueError:
        return {"success": False, "message": "root_hex is not valid hexadecimal"}

    web3 = connect()
    contract = get_contract(web3)
    account = get_account()

    try:
        already_anchored = contract.functions.isAnchored(day).call()
    except Exception as error:
        return {
            "success": False,
            "message": "Could not read isAnchored from the contract. Check "
            "EVIDENCE_CONTRACT_ADDRESS in .env is correct. Underlying error: " + str(error),
        }

    if already_anchored:
        existing_root_bytes = contract.functions.getRoot(day).call()
        return {
            "success": False,
            "already_anchored": True,
            "existing_root_hex": existing_root_bytes.hex(),
            "message": "Day " + str(day) + " is already anchored on chain. "
            "Refusing to send a duplicate transaction — it would revert and waste gas.",
        }

    try:
        nonce = web3.eth.get_transaction_count(account.address)
    except Exception as error:
        return {
            "success": False,
            "message": "Could not read the account nonce from the network: " + str(error),
        }

    try:
        transaction = contract.functions.anchor(day, root_bytes).build_transaction(
            {
                "from": account.address,
                "nonce": nonce,
                "chainId": get_config()["POLYGON_CHAIN_ID"],
            }
        )
    except Exception as error:
        return {
            "success": False,
            "message": "Could not build the transaction, possibly insufficient POL for "
            "gas. Underlying error: " + str(error),
        }

    signed_transaction = account.sign_transaction(transaction)

    try:
        transaction_hash = web3.eth.send_raw_transaction(signed_transaction.raw_transaction)
    except Exception as error:
        error_text = str(error).lower()
        if "insufficient funds" in error_text:
            message = "Wallet does not have enough POL to pay for gas. Fund it from the Amoy faucet."
        elif "nonce too low" in error_text or "already known" in error_text:
            message = "Nonce already used — a previous transaction from this wallet may still be pending. Wait for it to confirm and try again."
        else:
            message = "Sending the transaction failed: " + str(error)
        return {"success": False, "message": message}

    try:
        receipt = web3.eth.wait_for_transaction_receipt(transaction_hash, timeout=180)
    except Exception:
        return {
            "success": False,
            "transaction_hash": transaction_hash.hex(),
            "message": "Transaction was sent but no receipt arrived within 180 seconds. "
            "Check the explorer URL to see if it eventually confirmed.",
            "explorer_url": AMOY_EXPLORER_TX_URL + transaction_hash.hex(),
        }

    if receipt.status == 0:
        return {
            "success": False,
            "transaction_hash": transaction_hash.hex(),
            "message": "Transaction was mined but reverted. The day was likely anchored "
            "by another transaction in the meantime.",
            "explorer_url": AMOY_EXPLORER_TX_URL + transaction_hash.hex(),
        }

    return {
        "success": True,
        "transaction_hash": transaction_hash.hex(),
        "block_number": receipt.blockNumber,
        "gas_used": receipt.gasUsed,
        "explorer_url": AMOY_EXPLORER_TX_URL + transaction_hash.hex(),
    }


def verify_root(day):
    web3 = connect()
    contract = get_contract(web3)
    config = get_config()

    try:
        anchored = contract.functions.isAnchored(day).call()
    except Exception as error:
        return {
            "anchored": False,
            "message": "Could not read isAnchored from the contract. Check "
            "EVIDENCE_CONTRACT_ADDRESS in .env is correct. Underlying error: " + str(error),
        }

    explorer_url = AMOY_EXPLORER_ADDRESS_URL + config["EVIDENCE_CONTRACT_ADDRESS"]

    if not anchored:
        return {
            "anchored": False,
            "root_hex": None,
            "anchored_at": None,
            "explorer_url": explorer_url,
        }

    root_bytes = contract.functions.getRoot(day).call()
    root_hex = root_bytes.hex()

    anchored_at_text = None
    try:
        event_logs = contract.events.RootAnchored.get_logs(
            from_block=0, to_block="latest", argument_filters={"day": day}
        )
        if len(event_logs) > 0:
            block_timestamp = event_logs[0]["args"]["timestamp"]
            anchored_at_text = datetime.fromtimestamp(block_timestamp, tz=timezone.utc).isoformat()
    except Exception:
        anchored_at_text = None

    return {
        "anchored": True,
        "root_hex": root_hex,
        "anchored_at": anchored_at_text,
        "explorer_url": explorer_url,
    }


def run_status_command():
    config = get_config()
    web3 = connect()
    account = get_account()
    contract = get_contract(web3)
    balance = check_balance()

    try:
        owner_address = contract.functions.owner().call()
    except Exception as error:
        owner_address = None
        owner_error = str(error)

    print("=" * 62)
    print("ANCHOR STATUS")
    print("=" * 62)
    print("Chain ID            :", web3.eth.chain_id)
    print("Wallet address       :", account.address)
    print("Wallet balance       :", balance, "POL")
    print("Contract address     :", config["EVIDENCE_CONTRACT_ADDRESS"])

    if owner_address is None:
        print("Contract owner       : could not read (", owner_error, ")")
    else:
        print("Contract owner       :", owner_address)
        if owner_address.lower() == account.address.lower():
            print("Owner matches wallet : yes")
        else:
            print("Owner matches wallet : no")
    print("=" * 62)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python anchor.py status")
        print("  python anchor.py submit <day> <root_hex>")
        print("  python anchor.py verify <day>")
    else:
        command = sys.argv[1]

        if command == "status":
            run_status_command()
        elif command == "submit":
            if len(sys.argv) < 4:
                print("Usage: python anchor.py submit <day> <root_hex>")
            else:
                result = submit_root(int(sys.argv[2]), sys.argv[3])
                print(result)
        elif command == "verify":
            if len(sys.argv) < 3:
                print("Usage: python anchor.py verify <day>")
            else:
                result = verify_root(int(sys.argv[2]))
                print(result)
        else:
            print("Unknown command:", command)
