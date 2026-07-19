#!/bin/python

import eth_account
import random
import string
import json
from pathlib import Path
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware


def merkle_assignment():
    """
    Generate the Merkle tree, select a leaf, create its proof,
    verify the account signature, and submit the proof.
    """

    # Generate the first 8192 prime numbers.
    num_of_primes = 8192
    primes = generate_primes(num_of_primes)

    # Convert each prime to bytes32.
    leaves = convert_leaves(primes)

    # Build the complete Merkle tree.
    tree = build_merkle(leaves)

    # Select a random leaf.
    # Index 0 is known to have already been claimed.
    random_leaf_index = random.randint(1, len(primes) - 1)

    print("Selected leaf index:", random_leaf_index)
    print("Selected prime:", primes[random_leaf_index])

    # Generate the Merkle proof for the selected leaf.
    proof = prove_merkle(tree, random_leaf_index)

    # Generate and sign a test challenge.
    challenge = "".join(
        random.choice(string.ascii_letters)
        for _ in range(32)
    )

    addr, sig = sign_challenge(challenge)

    if sign_challenge_verify(challenge, addr, sig):
        print("Submitting proof from address:", addr)

        tx_hash = send_signed_msg(
            proof,
            leaves[random_leaf_index]
        )

        print("Transaction hash:", tx_hash)


def generate_primes(num_primes):
    """
    Generate the first num_primes prime numbers.

    Returns:
        A list of prime numbers as integers.
    """
    primes_list = []
    candidate = 2

    while len(primes_list) < num_primes:
        is_prime = True

        # Only test possible divisors up to sqrt(candidate).
        divisor = 2

        while divisor * divisor <= candidate:
            if candidate % divisor == 0:
                is_prime = False
                break

            divisor += 1

        if is_prime:
            primes_list.append(candidate)

        candidate += 1

    return primes_list


def convert_leaves(primes_list):
    """
    Convert every prime integer to a 32-byte value.

    Returns:
        A list of bytes32 values.
    """
    leaves = []

    for prime in primes_list:
        prime_bytes = prime.to_bytes(
            length=32,
            byteorder="big"
        )

        leaves.append(prime_bytes)

    return leaves


def build_merkle(leaves):
    """
    Build a Merkle tree.

    tree[0] contains the leaves.
    tree[1] contains their parent hashes.
    The final level contains the Merkle root.
    """
    if len(leaves) == 0:
        return []

    tree = [leaves]

    current_level = leaves

    while len(current_level) > 1:
        next_level = []

        for index in range(0, len(current_level), 2):
            left = current_level[index]

            # Duplicate the final value if the level has an odd size.
            if index + 1 < len(current_level):
                right = current_level[index + 1]
            else:
                right = left

            parent_hash = hash_pair(left, right)
            next_level.append(parent_hash)

        tree.append(next_level)
        current_level = next_level

    return tree


def prove_merkle(merkle_tree, random_indx):
    """
    Create a Merkle proof for the leaf at random_indx.

    Returns:
        A list containing the sibling value from each level.
    """
    if len(merkle_tree) == 0:
        return []

    if random_indx < 0 or random_indx >= len(merkle_tree[0]):
        raise IndexError("Merkle leaf index is out of range")

    merkle_proof = []
    current_index = random_indx

    # Do not include the final root level in the proof.
    for level in merkle_tree[:-1]:
        # Even indices use the value on their right.
        if current_index % 2 == 0:
            sibling_index = current_index + 1

            # Handle a possible odd-size level.
            if sibling_index >= len(level):
                sibling_index = current_index

        # Odd indices use the value on their left.
        else:
            sibling_index = current_index - 1

        merkle_proof.append(level[sibling_index])

        # Find this node's parent index for the next level.
        current_index //= 2

    return merkle_proof


def sign_challenge(challenge):
    """
    Sign a challenge using the private key in sk.txt.

    Returns:
        address, signature in hexadecimal form
    """
    acct = get_account()

    addr = acct.address

    encoded_message = eth_account.messages.encode_defunct(
        text=challenge
    )

    signed_message = acct.sign_message(encoded_message)

    return addr, signed_message.signature.hex()


def send_signed_msg(proof, random_leaf):
    """
    Submit a Merkle proof and leaf to the BNB testnet contract.
    """
    chain = "bsc"

    acct = get_account()
    contract_address, abi = get_contract_info(chain)
    w3 = connect_to(chain)

    if not w3.is_connected():
        raise ConnectionError(
            "Could not connect to the BNB testnet"
        )

    contract = w3.eth.contract(
        address=Web3.to_checksum_address(contract_address),
        abi=abi
    )

    nonce = w3.eth.get_transaction_count(
        acct.address,
        "pending"
    )

    transaction = contract.functions.submit(
        proof,
        random_leaf
    ).build_transaction(
        {
            "from": acct.address,
            "nonce": nonce,
            "chainId": w3.eth.chain_id,
            "gasPrice": w3.eth.gas_price
        }
    )

    # Estimate gas and include a small safety margin.
    estimated_gas = w3.eth.estimate_gas(transaction)
    transaction["gas"] = int(estimated_gas * 1.2)

    signed_transaction = acct.sign_transaction(transaction)

    # web3.py versions differ in the attribute name.
    if hasattr(signed_transaction, "raw_transaction"):
        raw_transaction = signed_transaction.raw_transaction
    else:
        raw_transaction = signed_transaction.rawTransaction

    tx_hash = w3.eth.send_raw_transaction(raw_transaction)

    print("Waiting for transaction receipt...")

    receipt = w3.eth.wait_for_transaction_receipt(
        tx_hash,
        timeout=180
    )

    if receipt.status != 1:
        raise RuntimeError(
            "The transaction was mined but failed"
        )

    return tx_hash.hex()


# Helper functions that do not need to be modified
def connect_to(chain):
    """
    Takes a chain ('avax' or 'bsc') and returns a web3 instance
    connected to that chain.
    """
    if chain not in ["avax", "bsc"]:
        print(f"{chain} is not a valid option for 'connect_to()'")
        return None

    if chain == "avax":
        api_url = (
            "https://api.avax-test.network/ext/bc/C/rpc"
        )
    else:
        api_url = (
            "https://data-seed-prebsc-1-s1.binance.org:8545/"
        )

    w3 = Web3(Web3.HTTPProvider(api_url))

    w3.middleware_onion.inject(
        ExtraDataToPOAMiddleware,
        layer=0
    )

    return w3


def get_account():
    """
    Returns an account object recovered from the secret key
    in sk.txt.
    """
    cur_dir = Path(__file__).parent.absolute()

    with open(cur_dir.joinpath("sk.txt"), "r") as f:
        sk = f.readline().rstrip()

    if sk[0:2] == "0x":
        sk = sk[2:]

    return eth_account.Account.from_key(sk)


def get_contract_info(chain):
    """
    Returns a contract address and ABI from contract_info.json.
    """
    contract_file = (
        Path(__file__).parent.absolute()
        / "contract_info.json"
    )

    if not contract_file.is_file():
        contract_file = (
            Path(__file__).parent.parent.parent
            / "tests"
            / "contract_info.json"
        )

    with open(contract_file, "r") as f:
        d = json.load(f)
        d = d[chain]

    return d["address"], d["abi"]


def sign_challenge_verify(challenge, addr, sig):
    """
    Verify sign_challenge in the same manner as the grader.
    """
    eth_encoded_msg = (
        eth_account.messages.encode_defunct(
            text=challenge
        )
    )

    recovered_address = (
        eth_account.Account.recover_message(
            eth_encoded_msg,
            signature=sig
        )
    )

    if recovered_address == addr:
        print(
            f"Success: signed the challenge {challenge} "
            f"using address {addr}!"
        )
        return True

    print("Failure: The signature does not verify!")
    print(
        f"signature = {sig}\n"
        f"address = {addr}\n"
        f"challenge = {challenge}"
    )

    return False


def hash_pair(a, b):
    """
    Hash two bytes32 values after sorting them, matching
    OpenZeppelin's MerkleProof implementation.
    """
    if a < b:
        return Web3.solidity_keccak(
            ["bytes32", "bytes32"],
            [a, b]
        )

    return Web3.solidity_keccak(
        ["bytes32", "bytes32"],
        [b, a]
    )


if __name__ == "__main__":
    merkle_assignment()