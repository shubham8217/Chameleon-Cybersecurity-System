// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract LogStorage {
    struct LogEntry {
        string logHash;
        string metadata; // JSON string of minimal metadata (e.g. timestamp, ip)
        uint256 timestamp;
        address logger;
    }

    LogEntry[] public logs;
    address public owner;

    event LogAdded(uint256 indexed index, string logHash, address indexed logger);

    constructor() {
        owner = msg.sender;
    }

    function addLog(string memory _logHash, string memory _metadata) public {
        logs.push(LogEntry({
            logHash: _logHash,
            metadata: _metadata,
            timestamp: block.timestamp,
            logger: msg.sender
        }));
        emit LogAdded(logs.length - 1, _logHash, msg.sender);
    }

    function getLogCount() public view returns (uint256) {
        return logs.length;
    }

    function getLog(uint256 _index) public view returns (string memory, string memory, uint256, address) {
        require(_index < logs.length, "Index out of bounds");
        LogEntry memory entry = logs[_index];
        return (entry.logHash, entry.metadata, entry.timestamp, entry.logger);
    }
}
