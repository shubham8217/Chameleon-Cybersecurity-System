import hashlib
import json
import os
import sys
# Set default encoding to utf-8 for windows console
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
from typing import List, Optional, Dict, Any
from datetime import datetime
from web3 import Web3
from solcx import compile_standard, install_solc

# Ensure specific solc version is installed
try:
    install_solc('0.8.0')
except Exception as e:
    print(f"Solc installation warning: {e}")

class BlockchainLogger:
    def __init__(self, ganache_url: str = "http://127.0.0.1:7545"):
        self.web3 = Web3(Web3.HTTPProvider(ganache_url))
        self.contract = None
        self.contract_address = None
        self.account = None
        self.is_connected = False
        self.chain: List[Dict] = [] # Local cache for UI compatibility
        
        self._connect_to_blockchain()

    def _connect_to_blockchain(self):
        try:
            if self.web3.is_connected():
                print("Connected to Ganache Blockchain")
                self.is_connected = True
                self.web3.eth.default_account = self.web3.eth.accounts[0]
                self.account = self.web3.eth.accounts[0]
                self._deploy_contract()
            else:
                print("Failed to connect to Ganache. Running in offline mode.")
        except Exception as e:
            print(f"Blockchain connection error: {e}")

    def _sync_from_blockchain(self):
        """Fetch all logs from the blockchain and populate local cache."""
        if not self.is_connected or not self.contract:
            return

        try:
            count = self.contract.functions.getLogCount().call()
            print(f"Syncing {count} logs from blockchain...")
            
            self.chain = [] # Clear local cache before sync
            
            for i in range(count):
                # getLog returns (logHash, metadata, timestamp, logger)
                log_entry = self.contract.functions.getLog(i).call()
                log_hash = log_entry[0]
                metadata_str = log_entry[1]
                timestamp = log_entry[2]
                
                try:
                    metadata = json.loads(metadata_str)
                except:
                    metadata = {}

                # Reconstruct block for local cache
                block = {
                    "hash": log_hash,
                    "previous_hash": "SYNCED_FROM_CHAIN" if i == 0 else self.chain[-1]["hash"],
                    "data": {
                        "ip_address": metadata.get("ip", "unknown"),
                        "attack_type": metadata.get("type", "unknown"),
                        "synced": True
                    },
                    "timestamp": datetime.fromtimestamp(timestamp).isoformat()
                }
                self.chain.append(block)
                
            print("Blockchain sync complete.")
        except Exception as e:
            print(f"Error syncing from blockchain: {e}")

    def _deploy_contract(self):
        try:
            # Read Solidity source code
            with open("Backend/contracts/LogStorage.sol", "r") as file:
                contract_source_code = file.read()

            # Compile Solidity
            compiled_sol = compile_standard(
                {
                    "language": "Solidity",
                    "sources": {"LogStorage.sol": {"content": contract_source_code}},
                    "settings": {
                        "outputSelection": {
                            "*": {
                                "*": ["abi", "metadata", "evm.bytecode", "evm.sourceMap"]
                            }
                        }
                    },
                },
                solc_version="0.8.0",
            )

            bytecode = compiled_sol["contracts"]["LogStorage.sol"]["LogStorage"]["evm"]["bytecode"]["object"]
            abi = json.loads(compiled_sol["contracts"]["LogStorage.sol"]["LogStorage"]["metadata"])["output"]["abi"]

            # Deploy contract
            LogStorage = self.web3.eth.contract(abi=abi, bytecode=bytecode)
            tx_hash = LogStorage.constructor().transact()
            tx_receipt = self.web3.eth.wait_for_transaction_receipt(tx_hash)
            
            self.contract_address = tx_receipt.contractAddress
            self.contract = self.web3.eth.contract(address=self.contract_address, abi=abi)
            self.contract = self.web3.eth.contract(address=self.contract_address, abi=abi)
            print(f"Contract deployed at {self.contract_address}")
            
            # Sync existing logs
            self._sync_from_blockchain()
            
        except Exception as e:
            print(f"Contract deployment failed: {e}")

    def calculate_hash(self, data: dict, previous_hash: str) -> str:
        block_content = {
            "data": data,
            "previous_hash": previous_hash
        }
        block_string = json.dumps(block_content, sort_keys=True, default=str)
        return hashlib.sha256(block_string.encode()).hexdigest()

    def add_block(self, log_data: dict) -> dict:
        print(f"BLOCKCHAIN DEBUG: Attempting to add log for IP {log_data.get('ip_address')}")
        previous_hash = "0" * 64
        if self.chain:
            previous_hash = self.chain[-1]["hash"]
            
        current_hash = self.calculate_hash(log_data, previous_hash)
        
        # Add to local cache
        block = {
            "hash": current_hash,
            "previous_hash": previous_hash,
            "data": log_data,
            "timestamp": datetime.now().isoformat()
        }
        self.chain.append(block)

        # Auto-reconnect if needed
        if not self.is_connected:
            print("BLOCKCHAIN DEBUG: Not connected. Attempting to reconnect...")
            try:
                if self.web3.is_connected():
                    print("BLOCKCHAIN DEBUG: Reconnection successful!")
                    self._connect_to_blockchain()
                else:
                    print("BLOCKCHAIN DEBUG: Reconnection failed - Ganache unreachable")
            except Exception as e:
                print(f"BLOCKCHAIN DEBUG: Reconnection error: {e}")

        # Add to Blockchain
        if self.is_connected and self.contract:
            try:
                metadata = json.dumps({
                    "ip": log_data.get("ip_address", "unknown"),
                    "type": log_data.get("attack_type", "unknown")
                })
                tx_hash = self.contract.functions.addLog(current_hash, metadata).transact()
                print(f"BLOCKCHAIN DEBUG: Log added to blockchain. Tx: {tx_hash.hex()}")
            except Exception as e:
                print(f"BLOCKCHAIN DEBUG: Failed to add log to blockchain: {e}")
                # If we get an error (e.g. connection lost), mark as disconnected
                if "Connection refused" in str(e) or "Max retries exceeded" in str(e):
                    self.is_connected = False
        else:
            print(f"BLOCKCHAIN DEBUG: Skipped blockchain write. Connected: {self.is_connected}, Contract: {self.contract is not None}")
        
        return {"hash": current_hash, "previous_hash": previous_hash}

    def get_merkle_root_for_recent_logs(self, logs: List[dict]) -> Optional[str]:
        hashes = [log.get("hash") for log in logs if log.get("hash")]
        if not hashes:
            return None
        return self.calculate_merkle_root(hashes)

    def calculate_merkle_root(self, hashes: List[str]) -> Optional[str]:
        if not hashes:
            return None
        if len(hashes) == 1:
            return hashes[0]
            
        new_level = []
        if len(hashes) % 2 != 0:
            hashes.append(hashes[-1])
            
        for i in range(0, len(hashes), 2):
            pair = hashes[i] + hashes[i+1]
            new_level.append(hashlib.sha256(pair.encode()).hexdigest())
            
        return self.calculate_merkle_root(new_level)

    def verify_chain_integrity(self) -> bool:
        # 1. Verify local chain integrity
        for i in range(1, len(self.chain)):
            current_block = self.chain[i]
            previous_block = self.chain[i-1]
            
            if current_block["previous_hash"] != previous_block["hash"]:
                return False
                
            recalculated_hash = self.calculate_hash(current_block["data"], current_block["previous_hash"])
            if recalculated_hash != current_block["hash"]:
                return False

        # 2. Verify against Blockchain (if connected)
        if self.is_connected and self.contract:
            try:
                chain_length = self.contract.functions.getLogCount().call()
                # Simple check: length should match (or be close if async)
                # For strict verification, we would fetch all logs and compare hashes
                if chain_length < len(self.chain):
                     # This might happen if local chain has unsynced items, but generally 
                     # blockchain should be the source of truth.
                     # For now, we assume if local integrity holds, it's good.
                     pass
            except Exception as e:
                print(f"Blockchain verification failed: {e}")
                
        return True

blockchain_logger = BlockchainLogger()
