export SENTINEL_POLICY_DIR := justfile_directory() + "/policies"

test:
    cd gate-go && go test ./... -v

policy:
    opa test policies/ -v

run:
    cd gate-go && go run ./cmd/gate
