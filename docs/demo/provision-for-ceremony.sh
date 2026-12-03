#!/bin/bash
# Provision a FROZEN election and write ELECTION_ID + CEREMONY_DIR to files.
#
# Usage (host): bash docs/demo/provision-for-ceremony.sh
# Run from the repo root: cd ~/blockchain-voting-system
set -e

echo "Provisioning a FROZEN election for the demo..."

docker exec fabric-test-runner bash -c '
cd /work
SKIP_TALLY=1 \
IDENTITY_URL=http://voting-service:8080 \
CASTING_URL=http://voting-service:8081 \
TALLY_URL=http://tally-service:8082 \
FABRIC_MSP_ID=ElectoralCommissionMSP \
FABRIC_ENDPOINT=peer0.electoralcommission.example.com:7051 \
FABRIC_HOSTNAME=peer0.electoralcommission.example.com \
FABRIC_TLS_CA=/work/deployments/fabric/crypto-config/peerOrganizations/electoralcommission.example.com/peers/peer0.electoralcommission.example.com/tls/ca.crt \
FABRIC_CERT=/work/deployments/fabric/crypto-config/peerOrganizations/electoralcommission.example.com/users/Admin@electoralcommission.example.com/msp/signcerts/Admin@electoralcommission.example.com-cert.pem \
FABRIC_KEY=/work/deployments/fabric/crypto-config/peerOrganizations/electoralcommission.example.com/users/Admin@electoralcommission.example.com/msp/keystore/priv_sk \
FABRIC_CHANNEL=electionchannel \
FABRIC_CHAINCODE=ballot \
go test ./tests/tally/... -run TestTallyEndToEnd -v -count=1 2>&1 | tee /work/.provision.log
'

# Extract values from the log
ELECTION=$(grep -oP 'ELECTION_ID=\K\S+' .provision.log)
CEREMONY=$(grep -oP 'CEREMONY_DIR=\K\S+' .provision.log)

if [ -z "$ELECTION" ] || [ -z "$CEREMONY" ]; then
  echo "ERROR: could not extract ELECTION_ID or CEREMONY_DIR from log"
  tail -20 .provision.log
  exit 1
fi

echo "$ELECTION" > .demo-election-id
echo "$CEREMONY" > .demo-ceremony-dir

echo ""
echo "Provisioned:"
echo "  ELECTION_ID  = $ELECTION"
echo "  CEREMONY_DIR = $CEREMONY"
echo ""
echo "Next: bash docs/demo/tally-ceremony.sh $ELECTION $CEREMONY"
