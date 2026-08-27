// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract EvidenceAnchor {
    address public owner;
    mapping(uint256 => bytes32) private roots;
    mapping(uint256 => bool) private anchored;

    event RootAnchored(uint256 indexed day, bytes32 root, uint256 timestamp);

    constructor() {
        owner = msg.sender;
    }

    function anchor(uint256 day, bytes32 root) external {
        require(!anchored[day], "day already anchored");
        anchored[day] = true;
        roots[day] = root;
        emit RootAnchored(day, root, block.timestamp);
    }

    function getRoot(uint256 day) external view returns (bytes32) {
        return roots[day];
    }

    function isAnchored(uint256 day) external view returns (bool) {
        return anchored[day];
    }
}
