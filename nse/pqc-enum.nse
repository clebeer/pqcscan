local nmap = require "nmap"
local shortport = require "shortport"
local sslcert = require "sslcert"
local ssh2 = require "ssh2"
local stdnse = require "stdnse"
local string = require "string"
local table = require "table"
local tls = require "tls"

description = [[
Reports the post-quantum exposure of TLS and SSH services.

For TLS, the script sends one TLS 1.3 ClientHello per key-exchange group, each
offering a single group and an empty key_share. A server that supports the
group must answer with a HelloRetryRequest that selects it, so a group is only
reported when the server itself chose it. The hybrid (ECDH + ML-KEM) and pure
ML-KEM groups are probed, plus the common classical ones, and one TLS 1.2
handshake checks whether a pre-1.3 (always classical) connection is accepted.
The leaf certificate is read to classify authentication.

For SSH, the script reads the server's KEXINIT and classifies the advertised
key-exchange and host-key algorithms.

Only handshake openers are sent: the script never authenticates and never
sends application data. It is the Nmap counterpart of the pqcscan tool and
uses the same statuses and finding identifiers.

Key exchange status:
* <code>pqc</code>: a pure post-quantum key exchange is accepted
* <code>hybrid</code>: a hybrid key exchange is accepted
* <code>vulnerable</code>: only classical key exchange is accepted, so traffic
  captured today can be decrypted once a capable quantum computer exists
* <code>not assessed</code>: probes failed or timed out and no quantum-safe
  group was seen, so absence is not conclusive
]]

---
-- @usage
-- nmap -p 443,22 --script pqc-enum <target>
-- nmap -sV --script pqc-enum <target>
--
-- @args pqc-enum.classical Also probe classical TLS groups and TLS 1.2
--       (default: true). Set to false to send only the post-quantum probes.
--
-- @output
-- PORT    STATE SERVICE
-- 443/tcp open  https
-- | pqc-enum:
-- |   protocol: TLS
-- |   key_exchange: hybrid
-- |   authentication: classical
-- |   quantum_safe_groups:
-- |     X25519MLKEM768 (hybrid)
-- |   classical_groups:
-- |     x25519
-- |     secp256r1
-- |   certificate: ec 256 bits, ecdsa-with-SHA384
-- |   findings:
-- |     PQC-KEX-CLASSICAL-ALLOWED: clients without post-quantum support still negotiate a classical key exchange
-- |_    PQC-AUTH-CLASSICAL: authentication uses a classical algorithm, forgeable by a quantum computer (not retroactive)
--
-- @xmloutput
-- <elem key="protocol">TLS</elem>
-- <elem key="key_exchange">hybrid</elem>
-- <elem key="authentication">classical</elem>
-- <table key="quantum_safe_groups">
--   <elem>X25519MLKEM768 (hybrid)</elem>
-- </table>
-- <table key="classical_groups">
--   <elem>x25519</elem>
--   <elem>secp256r1</elem>
-- </table>
-- <elem key="certificate">ec 256 bits, ecdsa-with-SHA384</elem>
-- <table key="findings">
--   <elem>PQC-KEX-CLASSICAL-ALLOWED: ...</elem>
--   <elem>PQC-AUTH-CLASSICAL: ...</elem>
-- </table>

author = "Clebeer"
license = "Simplified (2-clause) BSD license--See https://nmap.org/svn/docs/licenses/BSD-simplified"
categories = {"safe", "discovery"}

portrule = function(host, port)
  if port.protocol ~= "tcp" then
    return false
  end
  return shortport.ssh(host, port) or shortport.ssl(host, port)
    or sslcert.getPrepareTLSWithoutReconnect(port) ~= nil
end

-- TLS named groups: IANA codepoint, name, category
local QUANTUM_SAFE_GROUPS = {
  {0x11EC, "X25519MLKEM768", "hybrid"},
  {0x11EB, "SecP256r1MLKEM768", "hybrid"},
  {0x11ED, "SecP384r1MLKEM1024", "hybrid"},
  {0x6399, "X25519Kyber768Draft00", "hybrid"},
  {0x0200, "MLKEM512", "pqc"},
  {0x0201, "MLKEM768", "pqc"},
  {0x0202, "MLKEM1024", "pqc"},
}
local CLASSICAL_GROUPS = {
  {29, "x25519", "classical"},
  {23, "secp256r1", "classical"},
  {24, "secp384r1", "classical"},
  {25, "secp521r1", "classical"},
  {30, "x448", "classical"},
  {256, "ffdhe2048", "classical"},
  {257, "ffdhe3072", "classical"},
}

local TLS13_CIPHERS = {
  "TLS_AKE_WITH_AES_128_GCM_SHA256",
  "TLS_AKE_WITH_AES_256_GCM_SHA384",
  "TLS_AKE_WITH_CHACHA20_POLY1305_SHA256",
}
local TLS12_CIPHERS = {
  "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
  "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
  "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
  "TLS_RSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
  "TLS_RSA_WITH_AES_128_CBC_SHA",
}

-- The library's default signature list omits ecdsa_secp384r1_sha384 and
-- rsa_*_sha384, so a server with such a certificate would refuse every probe
-- and look like it supports no group at all. Offer a complete list instead.
local SIGNATURE_ALGORITHMS
do
  local ids = {
    0x0403, 0x0503, 0x0603, -- ecdsa_secp256r1_sha256, secp384r1_sha384, secp521r1_sha512
    0x0807, 0x0808, -- ed25519, ed448
    0x0804, 0x0805, 0x0806, -- rsa_pss_rsae_sha256/384/512
    0x0809, 0x080A, 0x080B, -- rsa_pss_pss_sha256/384/512
    0x0401, 0x0501, 0x0601, -- rsa_pkcs1_sha256/384/512
    0x0904, 0x0905, 0x0906, -- mldsa44, mldsa65, mldsa87
    0x0201, 0x0203, -- rsa_pkcs1_sha1, ecdsa_sha1
  }
  local packed = {}
  for i, id in ipairs(ids) do
    packed[i] = string.pack(">I2", id)
  end
  SIGNATURE_ALGORITHMS = string.pack(">s2", table.concat(packed))
end
-- x25519, secp256r1, secp384r1, secp521r1 for the TLS 1.2 handshake
local TLS12_CURVES = string.pack(">s2", string.pack(">I2I2I2I2", 29, 23, 24, 25))
local UNCOMPRESSED_POINTS = "\x01\x00"

local MSG_KEX_CLASSICAL = "clients without post-quantum support still negotiate a classical key exchange"
local MSG_KEX_NONE = "no hybrid or post-quantum key exchange is accepted: traffic recorded today can be decrypted by a future quantum computer"
local MSG_AUTH = "authentication uses a classical algorithm, forgeable by a quantum computer (not retroactive)"
local MSG_INCOMPLETE = "some probes got no answer (timeout or connection failure): the absence of an algorithm is not conclusive"

-- Sends one ClientHello and returns the first ServerHello body, or
-- nil plus "refused" (alert or orderly close) or "error" (no answer).
local function hello(host, port, t)
  local timeout = ((host.times and host.times.timeout) or 5) * 1000 + 5000
  local status, sock, err
  local specialized = sslcert.getPrepareTLSWithoutReconnect(port)
  if specialized then
    status, sock = specialized(host, port)
    if not status then
      stdnse.debug1("STARTTLS failed: %s", sock)
      return nil, "error"
    end
  else
    sock = nmap.new_socket()
    sock:set_timeout(timeout)
    status, err = sock:connect(host, port)
    if not status then
      stdnse.debug1("connect failed: %s", err)
      sock:close()
      return nil, "error"
    end
  end
  sock:set_timeout(timeout)

  status, err = sock:send(tls.client_hello(t))
  if not status then
    stdnse.debug1("send failed: %s", err)
    sock:close()
    return nil, "error"
  end

  local buffer, i, fragment = "", 1, nil
  while true do
    local record
    i, record = tls.record_read(buffer, i, fragment)
    if not record then
      status, buffer, err = tls.record_buffer(sock, buffer, i)
      if not status then
        sock:close()
        -- EOF without an alert is how some servers refuse; anything else
        -- (timeout, reset) says nothing about support.
        return nil, (err == "EOF") and "refused" or "error"
      end
      i, record = tls.record_read(buffer, i, fragment)
      if not record then
        sock:close()
        return nil, "error"
      end
    end
    fragment = record.fragment
    if record.type == "alert" then
      -- warning-level alerts other than close_notify may precede the hello
      local fatal = false
      for _, body in ipairs(record.body) do
        stdnse.debug2("alert: %s %s", body.level, body.description)
        if body.level ~= "warning" or body.description == "close_notify" then
          fatal = true
        end
      end
      if fatal or #record.body == 0 then
        sock:close()
        return nil, "refused"
      end
    elseif record.type == "handshake" then
      for _, body in ipairs(record.body) do
        if body.type == "server_hello" then
          sock:close()
          return body
        end
      end
    end
  end
end

-- "yes" only when the server itself selected the group.
local function probe_group(host, port, servername, id)
  local wanted = string.pack(">I2", id)
  local extensions = {
    supported_versions = "\x02\x03\x04", -- TLS 1.3 only
    elliptic_curves = string.pack(">s2", wanted),
    signature_algorithms = SIGNATURE_ALGORITHMS,
    -- key_share is left to the library, which sends it empty: the server
    -- has to answer with a HelloRetryRequest naming the group
  }
  if servername then
    extensions.server_name = tls.EXTENSION_HELPERS.server_name(servername)
  end
  local sh, why = hello(host, port, {
    protocol = "TLSv1.3", ciphers = TLS13_CIPHERS, compressors = {"NULL"}, extensions = extensions,
  })
  if not sh then
    return why == "refused" and "no" or "error"
  end
  local share = sh.extensions and sh.extensions.key_share
  if share and share:sub(1, 2) == wanted then
    return "yes"
  end
  return "no"
end

local function probe_tls12(host, port, servername)
  local extensions = {
    signature_algorithms = SIGNATURE_ALGORITHMS,
    elliptic_curves = TLS12_CURVES,
    ec_point_formats = UNCOMPRESSED_POINTS,
  }
  if servername then
    extensions.server_name = tls.EXTENSION_HELPERS.server_name(servername)
  end
  local sh, why = hello(host, port, {
    protocol = "TLSv1.2", ciphers = TLS12_CIPHERS, compressors = {"NULL"}, extensions = extensions,
  })
  if not sh then
    return why == "refused" and "no" or "error"
  end
  return (sh.protocol and sh.protocol ~= "TLSv1.3") and "yes" or "no"
end

local PQ_SIG_MARKERS = {"ml%-dsa", "mldsa", "slh%-dsa", "slhdsa", "sphincs", "falcon", "dilithium"}

local function is_pq_signature(name)
  name = string.lower(name or "")
  for _, marker in ipairs(PQ_SIG_MARKERS) do
    if name:find(marker) then
      return true
    end
  end
  return false
end

local function action_tls(host, port)
  local out = stdnse.output_table()
  out.protocol = "TLS"
  local servername = tls.servername(host)
  local with_classical = stdnse.get_script_args(SCRIPT_NAME .. ".classical")
  with_classical = not (with_classical == "false" or with_classical == "0" or with_classical == "no")

  local incomplete = false
  local safe, classical = {}, {}
  local best -- "pqc" beats "hybrid"
  local function run(groups, into)
    for _, g in ipairs(groups) do
      local res = probe_group(host, port, servername, g[1])
      stdnse.debug1("group %s (0x%04X): %s", g[2], g[1], res)
      if res == "yes" then
        if g[3] == "classical" then
          into[#into + 1] = g[2]
        else
          into[#into + 1] = ("%s (%s)"):format(g[2], g[3])
          if g[3] == "pqc" or not best then
            best = g[3]
          end
        end
      elseif res == "error" then
        incomplete = true
      end
    end
  end

  run(QUANTUM_SAFE_GROUPS, safe)
  local tls12 = "skipped"
  if with_classical then
    run(CLASSICAL_GROUPS, classical)
    tls12 = probe_tls12(host, port, servername)
    if tls12 == "error" then
      incomplete = true
    end
  end

  local findings = {}
  if best then
    out.key_exchange = best
    if #classical > 0 or tls12 == "yes" then
      findings[#findings + 1] = "PQC-KEX-CLASSICAL-ALLOWED: " .. MSG_KEX_CLASSICAL
    end
  elseif incomplete then
    -- nothing quantum-safe seen, but not every probe was answered:
    -- absence is not conclusive, so do not call it vulnerable
    out.key_exchange = "not assessed"
  elseif #classical > 0 or tls12 == "yes" then
    out.key_exchange = "vulnerable"
    findings[#findings + 1] = "PQC-KEX-NONE: " .. MSG_KEX_NONE
  else
    -- no handshake was accepted at all (or the classical side was not
    -- probed): nothing was observed that supports a verdict
    out.key_exchange = "not assessed"
  end

  out.authentication = "not assessed"
  local status, cert = sslcert.getCertificate(host, port)
  local cert_line
  if status and cert then
    local sig = cert.sig_algorithm or "unknown"
    local kind = cert.pubkey and cert.pubkey.type or "unknown"
    local bits = cert.pubkey and cert.pubkey.bits
    cert_line = bits and ("%s %d bits, %s"):format(kind, bits, sig) or ("%s, %s"):format(kind, sig)
    if is_pq_signature(sig) and is_pq_signature(kind) then
      out.authentication = "pqc"
    elseif kind == "rsa" or kind == "ec" or kind == "dsa" or kind == "ed25519" or kind == "ed448" then
      out.authentication = "classical"
      findings[#findings + 1] = "PQC-AUTH-CLASSICAL: " .. MSG_AUTH
    elseif is_pq_signature(kind) then
      -- post-quantum key signed by a classical CA: the chain is forgeable
      out.authentication = "classical"
      findings[#findings + 1] = "PQC-AUTH-CLASSICAL: " .. MSG_AUTH
    else
      out.authentication = "unknown"
    end
    if kind == "rsa" and bits and bits < 2048 then
      findings[#findings + 1] = ("CERT-RSA-SHORT: RSA key of %d bits"):format(bits)
    end
  else
    stdnse.debug1("certificate not read: %s", cert or "unknown error")
  end

  if #safe > 0 then out.quantum_safe_groups = safe end
  if #classical > 0 then out.classical_groups = classical end
  if with_classical and tls12 ~= "error" then
    out.tls12_accepted = (tls12 == "yes")
  end
  if cert_line then out.certificate = cert_line end
  if incomplete then
    out.incomplete = true
    findings[#findings + 1] = "SCAN-INCOMPLETE: " .. MSG_INCOMPLETE
  end
  if #findings > 0 then out.findings = findings end
  return out
end

local SSH_PSEUDO_KEX = {["ext-info-s"] = true, ["ext-info-c"] = true}
local SSH_PQ_MARKERS = {"mlkem", "sntrup", "kyber", "frodo", "ntru", "bike", "hqc"}
local SSH_CLASSICAL_MARKERS = {"x25519", "curve25519", "nistp", "ecdh", "p256", "p384", "p521", "x448"}

local function has_any(name, markers)
  for _, m in ipairs(markers) do
    if name:find(m, 1, true) then
      return true
    end
  end
  return false
end

local function split_names(list)
  local names = {}
  for name in string.gmatch(list or "", "[^,]+") do
    names[#names + 1] = name
  end
  return names
end

local function action_ssh(host, port)
  local sock = nmap.new_socket()
  sock:set_timeout(((host.times and host.times.timeout) or 5) * 1000 + 5000)
  if not sock:connect(host, port) then
    return nil
  end
  -- banner and KEXINIT only: no key exchange is completed, no authentication
  if not sock:send("SSH-2.0-Nmap_PQC_Enum\r\n") then
    sock:close()
    return nil
  end
  local status, banner = sock:receive_buf("\r?\n", false)
  if not status then
    sock:close()
    return nil
  end
  local ssh = ssh2.transport
  if not sock:send(ssh.build(ssh.kex_init())) then
    sock:close()
    return nil
  end
  local response
  status, response = ssh.receive_packet(sock)
  sock:close()
  if not status then
    return nil
  end
  local parsed = ssh.parse_kex_init(ssh.payload(response))
  if not parsed or not parsed.kex_algorithms then
    return nil
  end

  local out = stdnse.output_table()
  out.protocol = "SSH"
  local safe, classical, findings = {}, {}, {}
  local best
  for _, name in ipairs(split_names(parsed.kex_algorithms)) do
    local lower = string.lower(name)
    if not SSH_PSEUDO_KEX[lower] and not lower:find("^kex%-strict%-") then
      if has_any(lower, SSH_PQ_MARKERS) then
        local cat = has_any(lower, SSH_CLASSICAL_MARKERS) and "hybrid" or "pqc"
        safe[#safe + 1] = ("%s (%s)"):format(name, cat)
        if cat == "pqc" or not best then
          best = cat
        end
      else
        classical[#classical + 1] = name
      end
    end
  end
  if best then
    out.key_exchange = best
    if #classical > 0 then
      findings[#findings + 1] = "PQC-KEX-CLASSICAL-ALLOWED: " .. MSG_KEX_CLASSICAL
    end
  elseif #classical > 0 then
    out.key_exchange = "vulnerable"
    findings[#findings + 1] = "PQC-KEX-NONE: " .. MSG_KEX_NONE
  else
    out.key_exchange = "not assessed"
  end

  local hostkeys = split_names(parsed.server_host_key_algorithms)
  local pq_keys, classical_keys = 0, 0
  for _, name in ipairs(hostkeys) do
    if is_pq_signature(name) then pq_keys = pq_keys + 1 else classical_keys = classical_keys + 1 end
  end
  if classical_keys > 0 then
    out.authentication = "classical"
    findings[#findings + 1] = "PQC-AUTH-CLASSICAL: " .. MSG_AUTH
  elseif pq_keys > 0 then
    out.authentication = "pqc"
  else
    out.authentication = "not assessed"
  end

  out.banner = banner
  if #safe > 0 then out.quantum_safe_kex = safe end
  if #classical > 0 then out.classical_kex = classical end
  if #hostkeys > 0 then out.host_key_algorithms = hostkeys end
  if #findings > 0 then out.findings = findings end
  return out
end

action = function(host, port)
  if shortport.ssh(host, port) then
    return action_ssh(host, port)
  end
  return action_tls(host, port)
end
