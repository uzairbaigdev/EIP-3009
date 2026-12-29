// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import { EIP3009Token } from "../src/EIP3009Token.sol";

/// @dev Minimal subset of Foundry's cheatcode interface, declared locally so
///      this project has zero external dependencies.
interface Vm {
    function startBroadcast() external;
    function stopBroadcast() external;
    function envOr(string calldata name, uint256 defaultValue) external returns (uint256);
}

/// @title DeployEIP3009
/// @notice Deploys EIP3009Token ("Saylani USD", sUSD, 6 decimals).
/// @dev Usage (local Anvil):
///        anvil
///        forge script script/DeployEIP3009.s.sol:DeployEIP3009 \
///          --rpc-url http://127.0.0.1:8545 \
///          --private-key <ANVIL_PRIVATE_KEY> --broadcast
///
///      Usage (Sepolia): set SEPOLIA_RPC_URL and PRIVATE_KEY in .env, then
///        forge script script/DeployEIP3009.s.sol:DeployEIP3009 \
///          --rpc-url sepolia --private-key $PRIVATE_KEY --broadcast
///
///      INITIAL_SUPPLY (in base units, 6 decimals) can be set in the
///      environment; it defaults to 1,000,000 sUSD minted to the deployer.
contract DeployEIP3009 {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    function run() external returns (EIP3009Token token) {
        uint256 initialSupply = vm.envOr("INITIAL_SUPPLY", 1_000_000 * 10 ** 6);

        vm.startBroadcast();
        token = new EIP3009Token("Saylani USD", "sUSD", 6, initialSupply);
        vm.stopBroadcast();
    }
}
