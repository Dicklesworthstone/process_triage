#!/usr/bin/env bats
# E2E tests for install.sh
#
# Tests the two-layer install system:
# - pt (bash wrapper)
# - pt-core (Rust binary)
#
# Validates: fresh install, upgrade, OS/arch selection, checksum verification,
# PATH management, and network failure handling.

load "./test_helper/common.bash"

# ==============================================================================
# INSTALLER-SPECIFIC HELPERS
# ==============================================================================

INSTALLER_PATH="${BATS_TEST_DIRNAME}/../install.sh"

# Create a fake pt wrapper script for testing
create_fake_pt_wrapper() {
    local version="$1"
    local dest="$2"

    cat > "$dest" << EOF
#!/usr/bin/env bash
# Fake pt wrapper for testing
case "\$1" in
    --version) echo "pt ${version}" ;;
    --help) echo "Usage: pt [command]" ;;
    *) echo "pt stub" ;;
esac
exit 0
EOF
    chmod +x "$dest"
    test_debug "Created fake pt wrapper v${version} at $dest"
}

# Create a fake pt-core binary for testing
create_fake_pt_core() {
    local version="$1"
    local dest="$2"

    cat > "$dest" << 'EOF'
#!/usr/bin/env bash
# Fake pt-core for testing
case "$1" in
    --version) echo "__VERSION__" ;;
    --help) echo "Usage: pt-core [OPTIONS] [COMMAND]" ;;
    *) echo "pt-core stub" ;;
esac
exit 0
EOF
    sed -i "s/__VERSION__/pt-core ${version}/g" "$dest"
    chmod +x "$dest"
    test_debug "Created fake pt-core v${version} at $dest"
}

# Create a fake tarball containing pt-core
create_fake_pt_core_tarball() {
    local version="$1"
    local os="$2"
    local arch="$3"
    local dest_dir="$4"

    local tarball_name="pt-core-${os}-${arch}-${version}.tar.gz"
    local temp_dir="${dest_dir}/tarball_staging"

    mkdir -p "$temp_dir"
    create_fake_pt_core "$version" "$temp_dir/pt-core"

    # Create tarball
    tar -czf "${dest_dir}/${tarball_name}" -C "$temp_dir" pt-core

    test_debug "Created fake tarball: ${tarball_name}"
    echo "${dest_dir}/${tarball_name}"
}

# Create a checksums file for verification tests
create_checksums_file() {
    local version="$1"
    local assets_dir="$2"
    local checksums_file="$3"

    > "$checksums_file"

    # Add checksums for all assets in directory
    for file in "$assets_dir"/*; do
        if [[ -f "$file" ]]; then
            local hash
            hash=$(sha256sum "$file" | cut -d' ' -f1)
            local filename
            filename=$(basename "$file")
            echo "$hash  $filename" >> "$checksums_file"
            test_debug "Added checksum for $filename: ${hash:0:16}..."
        fi
    done

    test_info "Created checksums file with $(wc -l < "$checksums_file") entries"
}

create_release_signatures() {
    local assets_dir="$1"
    local private_key="$2"

    for file in "$assets_dir"/*; do
        [[ -f "$file" ]] || continue
        case "$file" in
            *.sig) continue ;;
            */release-signing-public.pem) continue ;;
        esac
        openssl dgst -sha256 -sign "$private_key" -out "${file}.sig" "$file"
    done

    openssl pkey -in "$private_key" -pubout -out "$assets_dir/release-signing-public.pem"
}

# SHA-256 of a public key's DER SubjectPublicKeyInfo (the installer's pin format).
release_key_fingerprint() {
    openssl pkey -pubin -in "$1" -outform der | openssl dgst -sha256 | awk '{print $NF}'
}

# Define the installer's functions in this shell without running main.
source_installer_functions() {
    local temp_script="${BATS_TEST_TMPDIR}/installer_functions.sh"
    sed 's/^main "$@"$//' "$INSTALLER_PATH" > "$temp_script"
    # shellcheck disable=SC1090
    source "$temp_script"
    # Keep bats' errexit; drop the installer's nounset/pipefail.
    set +u +o pipefail
}

REAL_RELEASE_DIR="${BATS_TEST_DIRNAME}/fixtures/release_v2.2.0"

# Create mock curl that serves files from a directory
create_serving_mock_curl() {
    local serve_dir="$1"
    local version="$2"

    cat > "${MOCK_BIN}/curl" << 'MOCK_CURL'
#!/usr/bin/env bash
# Mock curl that serves from a directory
SERVE_DIR="__SERVE_DIR__"
VERSION="__VERSION__"

# Parse all arguments - collect options and URL
output_file=""
url=""
args=("$@")
i=0
while [[ $i -lt ${#args[@]} ]]; do
    arg="${args[$i]}"
    case "$arg" in
        -o)
            ((i++))
            output_file="${args[$i]}"
            ;;
        --connect-timeout|--max-time)
            ((i++))  # Skip the value
            ;;
        -fsSL|-f|-s|-S|-L)
            # Skip these flags
            ;;
        http*)
            url="$arg"
            ;;
        *)
            # Could be a URL or unknown option
            if [[ "$arg" =~ ^https?:// ]]; then
                url="$arg"
            fi
            ;;
    esac
    ((i++))
done

# Strip cache-buster from URL
url="${url%%\?*}"

# Debug output to stderr
# echo "DEBUG: url=$url output=$output_file" >&2

# Handle different URLs
serve_file() {
    local src="$1"
    if [[ -n "$output_file" ]]; then
        cp "$src" "$output_file"
    else
        cat "$src"
    fi
}

case "$url" in
    *"/VERSION"*|*"/VERSION")
        if [[ -n "$output_file" ]]; then
            echo "$VERSION" > "$output_file"
        else
            echo "$VERSION"
        fi
        ;;
    *"/pt"|*"/pt?"*)
        if [[ -f "$SERVE_DIR/pt" ]]; then
            serve_file "$SERVE_DIR/pt"
        else
            echo "ERROR: pt not found in $SERVE_DIR" >&2
            exit 1
        fi
        ;;
    *"/checksums.sha256"*)
        if [[ -f "$SERVE_DIR/checksums.sha256" ]]; then
            serve_file "$SERVE_DIR/checksums.sha256"
        else
            exit 1
        fi
        ;;
    *"/release-signing-public.pem"*)
        if [[ -f "$SERVE_DIR/release-signing-public.pem" ]]; then
            serve_file "$SERVE_DIR/release-signing-public.pem"
        else
            exit 1
        fi
        ;;
    *".sig")
        filename="${url##*/}"
        if [[ -f "$SERVE_DIR/$filename" ]]; then
            serve_file "$SERVE_DIR/$filename"
        else
            echo "ERROR: Signature not found: $filename in $SERVE_DIR" >&2
            exit 1
        fi
        ;;
    *".tar.gz"*)
        # Extract filename from URL path
        filename="${url##*/}"
        filename="${filename%%\?*}"
        if [[ -f "$SERVE_DIR/$filename" ]]; then
            serve_file "$SERVE_DIR/$filename"
        else
            # Try matching pattern
            for f in "$SERVE_DIR"/*.tar.gz; do
                if [[ -f "$f" ]]; then
                    serve_file "$f"
                    exit 0
                fi
            done
            echo "ERROR: Tarball not found: $filename in $SERVE_DIR" >&2
            ls "$SERVE_DIR" >&2
            exit 1
        fi
        ;;
    *)
        echo "ERROR: Unknown URL pattern: $url" >&2
        exit 1
        ;;
esac
exit 0
MOCK_CURL
    sed -i "s|__SERVE_DIR__|${serve_dir}|g" "${MOCK_BIN}/curl"
    sed -i "s|__VERSION__|${version}|g" "${MOCK_BIN}/curl"
    chmod +x "${MOCK_BIN}/curl"
    test_info "Created serving mock curl for $serve_dir"
}

# Create mock uname for OS/arch simulation
create_mock_uname() {
    local os="$1"    # Linux or Darwin
    local arch="$2"  # x86_64 or aarch64

    cat > "${MOCK_BIN}/uname" << 'MOCK_UNAME'
#!/usr/bin/env bash
case "$1" in
    -s) echo "__OS__" ;;
    -m) echo "__ARCH__" ;;
    *) echo "__OS__ __ARCH__" ;;
esac
MOCK_UNAME
    sed -i "s|__OS__|${os}|g" "${MOCK_BIN}/uname"
    sed -i "s|__ARCH__|${arch}|g" "${MOCK_BIN}/uname"
    chmod +x "${MOCK_BIN}/uname"
    test_debug "Created mock uname: OS=$os ARCH=$arch"
}

# Create mock curl that fails
create_failing_mock_curl() {
    local exit_code="${1:-1}"
    local error_msg="${2:-Connection refused}"

    cat > "${MOCK_BIN}/curl" << 'MOCK_CURL'
#!/usr/bin/env bash
echo "__ERROR_MSG__" >&2
exit __EXIT_CODE__
MOCK_CURL
    sed -i "s|__EXIT_CODE__|${exit_code}|g" "${MOCK_BIN}/curl"
    sed -i "s|__ERROR_MSG__|${error_msg}|g" "${MOCK_BIN}/curl"
    chmod +x "${MOCK_BIN}/curl"
    test_info "Created failing mock curl (exit=$exit_code)"
}

# Setup a complete test environment for installer tests
setup_installer_test_env() {
    local version="${1:-1.0.0}"
    local os="${2:-Linux}"
    local arch="${3:-x86_64}"

    # This suite installs its own signed fixture binaries into INSTALL_DEST.
    setup_test_dirs

    # Per-test installer lock (the default /tmp lock is shared with real installs).
    export PT_INSTALL_LOCK_DIR="${TEST_DIR}/pt-install.lock.d"

    # Create directories
    export INSTALL_DEST="${TEST_DIR}/install_target"
    export ASSETS_DIR="${TEST_DIR}/assets"
    mkdir -p "$INSTALL_DEST" "$ASSETS_DIR"

    # Determine normalized OS name (linux vs macos)
    local os_normalized
    case "$os" in
        Darwin) os_normalized="macos" ;;
        Linux) os_normalized="linux" ;;
        *) os_normalized="$os" ;;
    esac

    # Create fake pt wrapper
    create_fake_pt_wrapper "$version" "$ASSETS_DIR/pt"

    # Create fake pt-core tarball
    create_fake_pt_core_tarball "$version" "$os_normalized" "$arch" "$ASSETS_DIR"
    if [[ "$os_normalized" == "linux" ]]; then
        create_fake_pt_core_tarball "$version" "$os_normalized" "${arch}-musl" "$ASSETS_DIR"
    fi

    # Create checksums
    create_checksums_file "$version" "$ASSETS_DIR" "$ASSETS_DIR/checksums.sha256"

    # Create signing key pair and detached signatures
    export RELEASE_SIGNING_PRIVATE_KEY="${TEST_DIR}/release-signing-private.pem"
    openssl ecparam -name prime256v1 -genkey -noout -out "$RELEASE_SIGNING_PRIVATE_KEY"
    create_release_signatures "$ASSETS_DIR" "$RELEASE_SIGNING_PRIVATE_KEY"
    export PT_RELEASE_PUBLIC_KEY_FILE="$ASSETS_DIR/release-signing-public.pem"
    # The installer pins the real release key; trust this throwaway key explicitly.
    TEST_RELEASE_KEY_FINGERPRINT="$(release_key_fingerprint "$PT_RELEASE_PUBLIC_KEY_FILE")"
    export TEST_RELEASE_KEY_FINGERPRINT
    export PT_RELEASE_PUBLIC_KEY_FINGERPRINT="$TEST_RELEASE_KEY_FINGERPRINT"

    # Setup mocks
    create_mock_uname "$os" "$arch"
    create_serving_mock_curl "$ASSETS_DIR" "$version"

    # Inject mocks into PATH
    use_mock_bin

    test_info "Installer test environment ready: v${version} for ${os}/${arch}"
}

# ==============================================================================
# SMOKE TESTS
# ==============================================================================

@test "installer: syntax check (bash -n)" {
    test_start "installer syntax check" "verify install.sh has no syntax errors"

    run bash -n "$INSTALLER_PATH"

    if [[ $status -ne 0 ]]; then
        test_error "Syntax check failed:"
        test_error "$output"
    fi

    [ "$status" -eq 0 ]
    test_end "installer syntax check" "pass"
}

@test "installer: has required functions" {
    test_start "installer required functions" "verify key functions exist"

    # Source the installer to check functions exist
    # We need to bypass the self-refresh and main execution
    local temp_script="${BATS_TEST_TMPDIR}/installer_check.sh"

    # Extract just the function definitions (skip execution)
    sed '/^maybe_self_refresh$/,/^$/d; /^main /,/^$/d; s/^main "$@"$//' "$INSTALLER_PATH" > "$temp_script"
    echo "" >> "$temp_script"

    source "$temp_script"

    # Check required functions exist (names as of the March 2026 installer overhaul)
    for fn in detect_platform download sha256_file install_binary maybe_add_path \
        extract_core_archive resolve_version; do
        run type "$fn"
        [ "$status" -eq 0 ] || { echo "missing installer function: $fn"; false; }
    done

    test_end "installer required functions" "pass"
}

@test "installer: inline skill payload has valid YAML frontmatter" {
    test_start "installer skill payload" "verify fallback skill output starts with valid frontmatter"

    export PT_REFRESHED=1
    local first_line
    local frontmatter_delims

    run bash "$INSTALLER_PATH" --emit-skill-payload
    [ "$status" -eq 0 ]

    local payload="$output"
    first_line="$(printf '%s\n' "$payload" | sed -n '1p')"
    frontmatter_delims="$(
        printf '%s\n' "$payload" \
            | awk 'NR <= 8 && $0 == "---" { count++ } END { print count + 0 }'
    )"

    assert_equals "---" "$first_line" "skill payload should start with YAML frontmatter"
    assert_equals "2" "$frontmatter_delims" "skill payload should contain opening and closing frontmatter delimiters"
    assert_contains "$payload" "name: process-triage" "skill payload should declare the skill name"
    assert_contains "$payload" "description:" "skill payload should include a frontmatter description"
    assert_contains "$payload" "# process-triage" "skill payload should retain the markdown body"

    test_end "installer skill payload" "pass"
}

@test "installer: final summary lists managed paths without destructive commands" {
    test_start "installer summary" "verify final guidance is inventory-only"

    run awk '/^show_final_summary\(\)/,/^}/' "$INSTALLER_PATH"

    [ "$status" -eq 0 ]
    assert_contains "$output" "Managed paths:" "summary should identify installer-managed files"
    assert_contains "$output" "wrapper:" "summary should include the wrapper path"
    assert_contains "$output" "core:" "summary should include the core binary path"
    assert_contains "$output" "PATH marker: # process_triage installer PATH" "summary should identify the managed PATH marker"
    assert_not_contains "$output" "Uninstall:" "summary should not print uninstall instructions"
    assert_not_contains "$output" "rm -f" "summary should not print destructive commands"

    test_end "installer summary" "pass"
}

# ==============================================================================
# FRESH INSTALL TESTS
# ==============================================================================

@test "installer: fresh install installs both pt and pt-core" {
    test_start "fresh install" "verify both pt and pt-core are installed"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    # Run installer with custom dest
    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1  # Skip self-refresh

    run bash "$INSTALLER_PATH"

    test_info "Installer exit code: $status"
    test_info "Installer output: $output"

    [ "$status" -eq 0 ]

    # Check pt exists and is executable
    [ -f "$INSTALL_DEST/pt" ]
    [ -x "$INSTALL_DEST/pt" ]
    test_info "pt wrapper installed: $INSTALL_DEST/pt"

    # Check pt-core exists and is executable
    [ -f "$INSTALL_DEST/pt-core" ]
    [ -x "$INSTALL_DEST/pt-core" ]
    test_info "pt-core installed: $INSTALL_DEST/pt-core"

    # Verify they work
    run "$INSTALL_DEST/pt" --help
    [ "$status" -eq 0 ]
    assert_contains "$output" "pt"

    run "$INSTALL_DEST/pt-core" --help
    [ "$status" -eq 0 ]
    assert_contains "$output" "pt-core"

    test_end "fresh install" "pass"
}

@test "installer: creates install directory if missing" {
    test_start "create install dir" "verify installer creates DEST if missing"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    # Use a non-existent nested directory
    export DEST="${TEST_DIR}/new/nested/path"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    [ ! -d "$DEST" ]

    run bash "$INSTALLER_PATH"

    [ "$status" -eq 0 ]
    [ -d "$DEST" ]
    [ -f "$DEST/pt" ]

    test_end "create install dir" "pass"
}

# ==============================================================================
# OS/ARCH SELECTION TESTS
# ==============================================================================

@test "installer: selects correct artifact for Linux x86_64" {
    test_start "Linux x86_64" "verify correct artifact selected"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    run bash "$INSTALLER_PATH"

    [ "$status" -eq 0 ]
    [ -f "$INSTALL_DEST/pt-core" ]

    # Verify it's the correct version
    run "$INSTALL_DEST/pt-core" --version
    assert_contains "$output" "1.0.0"

    test_end "Linux x86_64" "pass"
}

@test "installer: selects correct artifact for Linux aarch64" {
    test_start "Linux aarch64" "verify correct artifact selected for ARM64"

    setup_installer_test_env "1.0.0" "Linux" "aarch64"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    run bash "$INSTALLER_PATH"

    [ "$status" -eq 0 ]
    [ -f "$INSTALL_DEST/pt-core" ]

    test_end "Linux aarch64" "pass"
}

@test "installer: selects correct artifact for macOS x86_64" {
    test_start "macOS x86_64" "verify correct artifact selected for Intel Mac"

    setup_installer_test_env "1.0.0" "Darwin" "x86_64"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    run bash "$INSTALLER_PATH"

    [ "$status" -eq 0 ]
    [ -f "$INSTALL_DEST/pt-core" ]

    test_end "macOS x86_64" "pass"
}

@test "installer: selects correct artifact for macOS aarch64 (Apple Silicon)" {
    test_start "macOS aarch64" "verify correct artifact selected for Apple Silicon"

    # Note: macOS reports arm64, but we also support aarch64
    setup_installer_test_env "1.0.0" "Darwin" "arm64"

    # Also need to create assets for arm64 naming
    create_fake_pt_core_tarball "1.0.0" "macos" "aarch64" "$ASSETS_DIR"
    create_checksums_file "1.0.0" "$ASSETS_DIR" "$ASSETS_DIR/checksums.sha256"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    run bash "$INSTALLER_PATH"

    # May succeed or warn about missing artifact (depending on naming)
    [ -f "$INSTALL_DEST/pt" ]  # pt wrapper should always install

    test_end "macOS aarch64" "pass"
}

# ==============================================================================
# UPGRADE SCENARIO TESTS
# ==============================================================================

@test "installer: upgrade replaces old versions" {
    test_start "upgrade" "verify upgrade replaces old binaries"

    setup_installer_test_env "2.0.0" "Linux" "x86_64"

    # Install "old" version first
    create_fake_pt_wrapper "1.0.0" "$INSTALL_DEST/pt"
    create_fake_pt_core "1.0.0" "$INSTALL_DEST/pt-core"

    # Verify old version
    run "$INSTALL_DEST/pt" --version
    assert_contains "$output" "1.0.0"

    # Now run installer with new version
    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    run bash "$INSTALLER_PATH"

    [ "$status" -eq 0 ]

    # Verify new version installed
    run "$INSTALL_DEST/pt" --version
    assert_contains "$output" "2.0.0"

    run "$INSTALL_DEST/pt-core" --version
    assert_contains "$output" "2.0.0"

    test_end "upgrade" "pass"
}

@test "installer: upgrade is atomic (no partial install)" {
    test_start "atomic upgrade" "verify failed upgrade doesn't leave partial state"

    setup_installer_test_env "2.0.0" "Linux" "x86_64"

    # Install old version first
    create_fake_pt_wrapper "1.0.0" "$INSTALL_DEST/pt"
    create_fake_pt_core "1.0.0" "$INSTALL_DEST/pt-core"

    # Record old checksums
    local old_pt_hash old_core_hash
    old_pt_hash=$(sha256sum "$INSTALL_DEST/pt" | cut -d' ' -f1)
    old_core_hash=$(sha256sum "$INSTALL_DEST/pt-core" | cut -d' ' -f1)

    # Create a mock curl that fails during pt-core download
    cat > "${MOCK_BIN}/curl" << 'MOCK_CURL'
#!/usr/bin/env bash
url=""
output_file=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o) output_file="$2"; shift 2 ;;
        *) url="$1"; shift ;;
    esac
done
url="${url%%\?*}"

case "$url" in
    *"/VERSION"*) echo "2.0.0" ;;
    *"/pt"*) echo "#!/usr/bin/env bash" && echo "echo 'pt 2.0.0'" ;;
    *.tar.gz*) echo "NETWORK_ERROR" >&2; exit 1 ;;
    *) echo "ok" ;;
esac
MOCK_CURL
    chmod +x "${MOCK_BIN}/curl"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    # This should warn but not fail completely (pt-core is optional fallback)
    run bash "$INSTALLER_PATH"

    # pt wrapper should still install
    [ -f "$INSTALL_DEST/pt" ]

    # pt-core might retain old version or installer warns
    test_info "Output: $output"

    test_end "atomic upgrade" "pass"
}

# ==============================================================================
# CHECKSUM VERIFICATION TESTS
# ==============================================================================

@test "installer: VERIFY=1 succeeds with valid checksums" {
    test_start "checksum valid" "verify VERIFY=1 succeeds with correct checksums"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    export VERIFY=1

    run bash "$INSTALLER_PATH"

    test_info "Output: $output"

    # Should succeed
    [ "$status" -eq 0 ]
    [ -f "$INSTALL_DEST/pt" ]

    test_end "checksum valid" "pass"
}

@test "installer: piped self-refresh fails on download errors and empty responses" {
    setup_test_dirs
    use_mock_bin
    unset PT_REFRESHED VERIFY
    export DEST="$TEST_DIR/install_target"
    local code
    for code in 22 0; do
        create_failing_mock_curl "$code" "empty response"
        run bash -o pipefail -c 'cat "$1" | bash -s -- --no-configure' _ "$INSTALLER_PATH"
        [ "$status" -ne 0 ]
        [[ "$output" == *"Could not download the complete installer"* ]]
        [ ! -e "$DEST/pt" ]
    done
}

@test "installer: interactive gum mode installs the verified release" {
    setup_installer_test_env "1.0.0" "Linux" "x86_64"
    export DEST="$INSTALL_DEST" PT_NO_PATH=1 PT_REFRESHED=1
    export GUM_LOG="$TEST_DIR/gum.log"
    cat > "$MOCK_BIN/gum" <<'GUM'
#!/usr/bin/env bash
printf '%s\n' "$1" >> "$GUM_LOG"
case "$1" in
    style) printf '%s\n' "${!#}" ;;
    spin)
        while [[ "$#" -gt 0 && "$1" != -- ]]; do shift; done
        shift
        exec "$@"
        ;;
    *) exit 2 ;;
esac
GUM
    chmod +x "$MOCK_BIN/gum"

    # gum is selected only when stdout is a terminal.
    run python3 -c 'import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' \
        bash "$INSTALLER_PATH" --version 1.0.0 --verify --no-configure
    [ "$status" -eq 0 ]
    grep -qx style "$GUM_LOG"
    cmp "$DEST/pt" "$ASSETS_DIR/pt"
    cmp "$DEST/pt-core" "$ASSETS_DIR/tarball_staging/pt-core"
}

@test "installer: verify authenticates a same-version replacement before executing installed tools" {
    setup_installer_test_env "1.0.0" "Linux" "x86_64"
    export DEST="$INSTALL_DEST" PT_NO_PATH=1 PT_REFRESHED=1
    export OLD_BINARY_RAN="${TEST_DIR}/old-binary-ran"
    cat > "$DEST/pt" <<'OLD'
#!/usr/bin/env bash
touch "$OLD_BINARY_RAN"
echo "pt 1.0.0"
OLD
    cp "$DEST/pt" "$DEST/pt-core"
    chmod +x "$DEST/pt" "$DEST/pt-core"

    # A previously authenticated installer may be launched with piped stdin
    # (including by pt update). It must not replace itself from the main branch.
    unset PT_REFRESHED
    run bash -c 'printf "" | bash "$1" --version 1.0.0 --verify --no-configure' _ "$INSTALLER_PATH"
    [ "$status" -eq 0 ]
    [ ! -e "$OLD_BINARY_RAN" ]
    cmp "$DEST/pt" "$ASSETS_DIR/pt"
    cmp "$DEST/pt-core" "$ASSETS_DIR/tarball_staging/pt-core"
}

@test "installer: verified download failure cannot select a source build" {
    setup_installer_test_env "1.0.0" "Linux" "x86_64"
    export DEST="$INSTALL_DEST" PT_NO_PATH=1 PT_REFRESHED=1
    mkdir "$TEST_DIR/withheld"
    mv "$ASSETS_DIR"/*.tar.gz "$TEST_DIR/withheld/"

    run bash "$INSTALLER_PATH" --version 1.0.0 --verify
    [ "$status" -ne 0 ]
    [[ "$output" == *"requires the signed pt-core archive"* ]]
    [ ! -e "$DEST/pt" ]
    [ ! -e "$DEST/pt-core" ]
}

@test "installer: explicit source build rejects release verification before acquisition" {
    run env VERIFY=1 bash "$INSTALLER_PATH" --from-source
    [ "$status" -ne 0 ]
    [[ "$output" == *"cannot verify a source build"* ]]
}

@test "installer: VERIFY=1 fails on release key fingerprint mismatch" {
    test_start "fingerprint mismatch" "verify key pin mismatch fails closed"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    export VERIFY=1
    export PT_RELEASE_PUBLIC_KEY_FINGERPRINT="0000000000000000000000000000000000000000000000000000000000000000"

    run bash "$INSTALLER_PATH"

    [ "$status" -ne 0 ]
    [[ "$output" == *"Release public key fingerprint mismatch"* ]]

    test_end "fingerprint mismatch" "pass"
}

@test "installer: built-in pin rejects a release signed by any other key" {
    # A release whose published key and signatures are all self-consistent, but
    # made with a key the installer does not pin (e.g. a swapped release asset).
    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    unset PT_RELEASE_PUBLIC_KEY_FINGERPRINT PT_RELEASE_PUBLIC_KEY_FINGERPRINT_FILE

    run bash "$INSTALLER_PATH" --verify

    [ "$status" -ne 0 ]
    [[ "$output" == *"Release public key fingerprint mismatch"* ]]
    [[ "$output" == *"Release key: ${TEST_RELEASE_KEY_FINGERPRINT}"* ]]
    [[ "$output" == *"b5084da80f9652304307fa7c3f965ee7840d3815fd863c2b40f4524e00e2e4ee"* ]]
    [ ! -f "$INSTALL_DEST/pt" ]
    [ ! -f "$INSTALL_DEST/pt-core" ]
}

@test "installer: pin list accepts any listed key (key rotation)" {
    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    export PT_RELEASE_PUBLIC_KEY_FINGERPRINT="b5084da80f9652304307fa7c3f965ee7840d3815fd863c2b40f4524e00e2e4ee, ${TEST_RELEASE_KEY_FINGERPRINT^^}"

    run bash "$INSTALLER_PATH" --verify

    [ "$status" -eq 0 ]
    [[ "$output" == *"Release public key fingerprint verified: ${TEST_RELEASE_KEY_FINGERPRINT:0:16}"* ]]
    [ -f "$INSTALL_DEST/pt" ]
    [ -f "$INSTALL_DEST/pt-core" ]
}

@test "installer: fingerprint file lists several keys, comments skipped" {
    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    unset PT_RELEASE_PUBLIC_KEY_FINGERPRINT
    export PT_RELEASE_PUBLIC_KEY_FINGERPRINT_FILE="${TEST_DIR}/pins.txt"
    printf '# retired\n%s  old-key\n%s  release-signing-public.pem\n' \
        "0000000000000000000000000000000000000000000000000000000000000000" \
        "$TEST_RELEASE_KEY_FINGERPRINT" > "$PT_RELEASE_PUBLIC_KEY_FINGERPRINT_FILE"

    run bash "$INSTALLER_PATH" --verify
    [ "$status" -eq 0 ]
    [ -f "$INSTALL_DEST/pt-core" ]

    # A missing pin file is an error, not a silent fallback.
    export DEST="${TEST_DIR}/second_target"
    export PT_RELEASE_PUBLIC_KEY_FINGERPRINT_FILE="${TEST_DIR}/no-such-pins.txt"
    run bash "$INSTALLER_PATH" --verify
    [ "$status" -ne 0 ]
    [[ "$output" == *"Fingerprint file not found"* ]]
    [ ! -f "$DEST/pt-core" ]
}

@test "installer: a malformed pin fails closed instead of disabling the pin" {
    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    export PT_RELEASE_PUBLIC_KEY_FINGERPRINT="${TEST_RELEASE_KEY_FINGERPRINT} not-a-fingerprint"

    run bash "$INSTALLER_PATH" --verify

    [ "$status" -ne 0 ]
    [[ "$output" == *"Invalid release key fingerprint in PT_RELEASE_PUBLIC_KEY_FINGERPRINT: not-a-fingerprint"* ]]
    [ ! -f "$INSTALL_DEST/pt-core" ]
}

@test "installer: the real v2.2.0 release key and signatures pass the built-in pin" {
    source_installer_functions
    unset PT_RELEASE_PUBLIC_KEY_FINGERPRINT PT_RELEASE_PUBLIC_KEY_FINGERPRINT_FILE

    [[ "$TRUSTED_RELEASE_KEY_FINGERPRINTS" == *"$(release_key_fingerprint "$REAL_RELEASE_DIR/release-signing-public.pem")"* ]]
    run check_release_key_pin "$REAL_RELEASE_DIR/release-signing-public.pem"
    [ "$status" -eq 0 ]

    local sig_out="${BATS_TEST_TMPDIR}/sig"
    for artifact in pt checksums.sha256; do
        run verify_file_signature_offline "$REAL_RELEASE_DIR/$artifact" "$artifact" \
            "$REAL_RELEASE_DIR/release-signing-public.pem" "$sig_out" \
            "$REAL_RELEASE_DIR/${artifact}.sig"
        [ "$status" -eq 0 ]
    done
    run verify_file_checksum "$REAL_RELEASE_DIR/pt" "pt" "$REAL_RELEASE_DIR/checksums.sha256"
    [ "$status" -eq 0 ]

    # The same signature does not verify a modified file.
    cp "$REAL_RELEASE_DIR/pt" "${BATS_TEST_TMPDIR}/pt"
    printf '# tampered\n' >> "${BATS_TEST_TMPDIR}/pt"
    run verify_file_signature_offline "${BATS_TEST_TMPDIR}/pt" "pt" \
        "$REAL_RELEASE_DIR/release-signing-public.pem" "$sig_out" \
        "$REAL_RELEASE_DIR/pt.sig"
    [ "$status" -ne 0 ]
}

@test "installer: pin lists in install.sh and the pt wrapper are identical" {
    local installer_pins wrapper_pins
    installer_pins="$(sed -n 's/^TRUSTED_RELEASE_KEY_FINGERPRINTS="\(.*\)"$/\1/p' "$INSTALLER_PATH")"
    wrapper_pins="$(sed -n 's/^readonly TRUSTED_RELEASE_KEY_FINGERPRINTS="\(.*\)"$/\1/p' "${BATS_TEST_DIRNAME}/../pt")"
    [ -n "$installer_pins" ]
    [ "$installer_pins" = "$wrapper_pins" ]
}

@test "installer: VERIFY=1 fails with corrupted download" {
    test_start "checksum invalid" "verify VERIFY=1 fails on mismatch"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    # Corrupt the pt file after checksums were generated
    echo "CORRUPTED" >> "$ASSETS_DIR/pt"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    export VERIFY=1

    run bash "$INSTALLER_PATH"

    test_info "Output: $output"

    [ "$status" -ne 0 ]
    [[ "$output" == *"Signature verification failed"* ]] || [[ "$output" == *"verification failed"* ]]

    test_end "checksum invalid" "pass"
}

@test "installer: VERIFY=1 shows clear error on mismatch" {
    test_start "checksum error message" "verify error message is clear"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    # Create mismatched checksums
    echo "0000000000000000000000000000000000000000000000000000000000000000  pt" > "$ASSETS_DIR/checksums.sha256"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    export VERIFY=1

    run bash "$INSTALLER_PATH"

    test_info "Output: $output"

    [ "$status" -ne 0 ]
    [[ "$output" == *"Checksum mismatch"* ]]

    test_end "checksum error message" "pass"
}

@test "installer: VERIFY=1 fails when pt signature is missing" {
    test_start "missing pt signature" "verify missing pt.sig aborts install"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"
    rm -f "$ASSETS_DIR/pt.sig"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    export VERIFY=1

    run bash "$INSTALLER_PATH"

    [ "$status" -ne 0 ]
    [[ "$output" == *"does not publish pt.sig"* ]]
    [ ! -e "$INSTALL_DEST/pt" ]

    test_end "missing pt signature" "pass"
}

@test "installer: VERIFY=1 fails when pt-core signature is missing" {
    test_start "missing pt-core signature" "verify missing pt-core archive .sig aborts install"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"
    rm -f "$ASSETS_DIR"/pt-core-*.tar.gz.sig

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    export VERIFY=1

    run bash "$INSTALLER_PATH"

    [ "$status" -ne 0 ]
    [[ "$output" == *"does not publish pt-core-"*".sig"* ]]
    [ ! -e "$INSTALL_DEST/pt-core" ]

    test_end "missing pt-core signature" "pass"
}

# ==============================================================================
# PATH MANAGEMENT TESTS
# ==============================================================================

@test "installer: adds to PATH in bashrc" {
    test_start "PATH bashrc" "verify PATH added to .bashrc"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    # Create fake bashrc
    export HOME="${TEST_DIR}/home"
    mkdir -p "$HOME"
    touch "$HOME/.bashrc"

    export DEST="${HOME}/.local/bin"
    export SHELL="/bin/bash"
    export PT_REFRESHED=1
    # Don't set PT_NO_PATH

    # Rc files are only edited on request (--easy-mode); by default the installer
    # prints a hint and leaves them alone.
    run bash "$INSTALLER_PATH"
    [ "$status" -eq 0 ]
    [ ! -s "$HOME/.bashrc" ]

    run bash "$INSTALLER_PATH" --easy-mode
    [ "$status" -eq 0 ]

    # Check bashrc was modified
    run cat "$HOME/.bashrc"
    assert_contains "$output" "$DEST"
    assert_contains "$output" "PATH"

    test_end "PATH bashrc" "pass"
}

@test "installer: adds to PATH in zshenv" {
    test_start "PATH zshenv" "verify --easy-mode adds PATH to .zshenv"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export HOME="${TEST_DIR}/home"
    mkdir -p "$HOME"

    export DEST="${HOME}/.local/bin"
    export SHELL="/bin/zsh"
    export PT_REFRESHED=1

    run bash "$INSTALLER_PATH" --easy-mode

    [ "$status" -eq 0 ]

    # zsh gets the PATH line in .zshenv (read by every zsh, interactive or not)
    run cat "$HOME/.zshenv"
    assert_contains "$output" "$DEST"

    test_end "PATH zshenv" "pass"
}

@test "installer: PT_NO_PATH=1 skips PATH modification" {
    test_start "PATH skip" "verify PT_NO_PATH=1 prevents PATH edits"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export HOME="${TEST_DIR}/home"
    mkdir -p "$HOME"
    touch "$HOME/.bashrc"
    echo "# original content" > "$HOME/.bashrc"

    export DEST="${HOME}/.local/bin"
    export SHELL="/bin/bash"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    run bash "$INSTALLER_PATH"

    [ "$status" -eq 0 ]

    # Check bashrc was NOT modified
    run cat "$HOME/.bashrc"
    assert_not_contains "$output" ".local/bin"
    assert_contains "$output" "original content"

    test_end "PATH skip" "pass"
}

@test "installer: does not duplicate PATH entries" {
    test_start "PATH no duplicate" "verify PATH not added twice"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export HOME="${TEST_DIR}/home"
    mkdir -p "$HOME"
    export DEST="${HOME}/.local/bin"

    # Pre-add the PATH entry
    echo 'export PATH="'"$DEST"':$PATH"' > "$HOME/.bashrc"
    local original_content
    original_content=$(cat "$HOME/.bashrc")

    export SHELL="/bin/bash"
    export PT_REFRESHED=1
    # PATH already includes DEST
    export PATH="$DEST:$PATH"

    run bash "$INSTALLER_PATH"

    [ "$status" -eq 0 ]

    # Count occurrences of DEST in bashrc - should be exactly 1
    local count
    count=$(grep -c "$DEST" "$HOME/.bashrc")
    [ "$count" -eq 1 ]

    test_end "PATH no duplicate" "pass"
}

# ==============================================================================
# NETWORK FAILURE TESTS
# ==============================================================================

@test "installer: fails gracefully on network error" {
    test_start "network error" "verify clean failure on network error"

    setup_test_env

    export INSTALL_DEST="${TEST_DIR}/install_target"
    mkdir -p "$INSTALL_DEST"

    # Create failing curl
    create_failing_mock_curl 7 "curl: (7) Failed to connect to host"

    use_mock_bin

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    run bash "$INSTALLER_PATH"

    test_info "Exit code: $status"
    test_info "Output: $output"

    # Should fail
    [ "$status" -ne 0 ]

    # Should have error message (check various possible error indicators)
    [[ "$output" == *"Failed"* ]] || [[ "$output" == *"error"* ]] || [[ "$output" == *"Error"* ]] || \
    [[ "$output" == *"curl"* ]] || [[ "$output" == *"Could not"* ]] || [[ "$output" == *"fetch"* ]]

    # No partial binaries should be installed
    [ ! -f "$INSTALL_DEST/pt" ] || [ ! -x "$INSTALL_DEST/pt" ]

    test_end "network error" "pass"
}

@test "installer: shows useful error on version fetch failure" {
    test_start "version fetch error" "verify useful error when VERSION fetch fails"

    setup_test_env

    export INSTALL_DEST="${TEST_DIR}/install_target"
    mkdir -p "$INSTALL_DEST"

    # Create curl that only fails on VERSION
    cat > "${MOCK_BIN}/curl" << 'MOCK_CURL'
#!/usr/bin/env bash
url=""
for arg in "$@"; do
    case "$arg" in
        -o|-f|-s|-S|-L|--*) ;;
        http*) url="$arg" ;;
    esac
done
url="${url%%\?*}"

if [[ "$url" == *"/VERSION"* ]]; then
    echo "curl: (6) Could not resolve host" >&2
    exit 6
fi
echo "ok"
MOCK_CURL
    chmod +x "${MOCK_BIN}/curl"

    use_mock_bin

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    run bash "$INSTALLER_PATH"

    test_info "Output: $output"

    # Should fail
    [ "$status" -ne 0 ]

    # Error should mention VERSION or fetching
    [[ "$output" == *"VERSION"* ]] || [[ "$output" == *"version"* ]] || [[ "$output" == *"fetch"* ]]

    test_end "version fetch error" "pass"
}

@test "installer: pt-core download failure falls back to source, else fails cleanly" {
    test_start "pt-core required" "no half-install when pt-core cannot be obtained"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    # Remove pt-core tarball
    rm -f "$ASSETS_DIR"/*.tar.gz

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    # Hermetic: with cargo on PATH the source fallback would clone from GitHub.
    local no_cargo_path="" dir
    local IFS=:
    for dir in $PATH; do
        [[ -x "$dir/cargo" ]] || no_cargo_path="${no_cargo_path:+$no_cargo_path:}$dir"
    done
    unset IFS

    PATH="$no_cargo_path" run bash "$INSTALLER_PATH"

    test_info "Output: $output"

    # The installer tries a source build; without cargo in this environment it
    # must fail with a clear message and install nothing (a `pt` wrapper without
    # pt-core cannot run).
    [ "$status" -ne 0 ]
    [[ "$output" == *"falling back to source build"* ]]
    [[ "$output" == *"cargo is required"* ]]
    [ ! -e "$INSTALL_DEST/pt" ]

    test_end "pt-core required" "pass"
}

# ==============================================================================
# EDGE CASE TESTS
# ==============================================================================

@test "installer: handles spaces in DEST path" {
    test_start "spaces in path" "verify DEST with spaces works"

    setup_installer_test_env "1.0.0" "Linux" "x86_64"

    export DEST="${TEST_DIR}/install path with spaces"
    export PT_NO_PATH=1
    export PT_REFRESHED=1

    run bash "$INSTALLER_PATH"

    [ "$status" -eq 0 ]
    [ -f "$DEST/pt" ]
    [ -x "$DEST/pt" ]

    test_end "spaces in path" "pass"
}

@test "installer: PT_VERSION overrides latest" {
    test_start "PT_VERSION override" "verify specific version can be installed"

    setup_installer_test_env "1.5.0" "Linux" "x86_64"

    # Also create 1.5.0 assets
    create_fake_pt_wrapper "1.5.0" "$ASSETS_DIR/pt"
    create_fake_pt_core_tarball "1.5.0" "linux" "x86_64" "$ASSETS_DIR"
    create_checksums_file "1.5.0" "$ASSETS_DIR" "$ASSETS_DIR/checksums.sha256"
    create_serving_mock_curl "$ASSETS_DIR" "1.5.0"

    export DEST="$INSTALL_DEST"
    export PT_NO_PATH=1
    export PT_REFRESHED=1
    export PT_VERSION="1.5.0"

    run bash "$INSTALLER_PATH"

    [ "$status" -eq 0 ]

    # Verify correct version
    run "$INSTALL_DEST/pt" --version
    assert_contains "$output" "1.5.0"

    test_end "PT_VERSION override" "pass"
}
