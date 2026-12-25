# Signs a tenant-guard v1 token.
require "base64"
require "openssl"
require "securerandom"

module TenantToken
  # `key` is the content of the key file, without surrounding whitespace.
  def self.sign(tenant, key, ttl: 3600, actor: "")
    b64 = ->(s) { Base64.urlsafe_encode64(s, padding: false) }
    payload = ["v1", b64.(tenant.to_s), b64.(actor), (Time.now.to_i + ttl).to_s, b64.(SecureRandom.random_bytes(12))].join(".")
    "#{payload}.#{b64.(OpenSSL::HMAC.digest("SHA256", key, payload))}"
  end
end

# ruby sign.rb <tenant> <key file> [actor]
if $PROGRAM_NAME == __FILE__
  key = File.binread(ARGV[1]).strip
  puts TenantToken.sign(ARGV[0], key, actor: ARGV[2] || "")
end
