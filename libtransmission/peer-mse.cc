// This file Copyright © Mnemosyne LLC.
// It may be used under GPLv2 (SPDX: GPL-2.0-only), GPLv3 (SPDX: GPL-3.0-only),
// or any future license endorsed by Mnemosyne LLC.
// License text can be found in the licenses/ folder.

#include <array>
#include <cstddef> // std::byte
#include <cstdint>
#include <limits> // std::numeric_limits
#include <ranges>
#include <string_view>

#ifdef WITH_OPENSSL
#include <memory>
#include <openssl/bn.h>
#else
#include <math/wide_integer/uintwide_t.h>
#endif

#include "libtransmission/crypto-utils.h" // tr_sha1
#include "libtransmission/peer-mse.h"
#include "libtransmission/tr-arc4.h"
#include "libtransmission/tr-assert.h"
#include "libtransmission/types.h" // tr_sha1_digest_t

// workaround bug in GCC < 10.4
// https://gcc.gnu.org/bugzilla/show_bug.cgi?id=99859
#if __GNUC__ < 10 || (__GNUC__ == 10 && __GNUC_MINOR__ < 4)
#define PRIME_CONSTEXPR const
#else
#define PRIME_CONSTEXPR constexpr
#endif

using namespace std::literals;

namespace
{
#ifdef WITH_OPENSSL

struct BnDeleter
{
    void operator()(BIGNUM* bn) const noexcept
    {
        BN_free(bn);
    }
};

struct BnCtxDeleter
{
    void operator()(BN_CTX* ctx) const noexcept
    {
        BN_CTX_free(ctx);
    }
};

using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxDeleter>;

constexpr std::array<unsigned char, tr_message_stream_encryption::DH::KeySize> PrimeBytes = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x3A, 0x36, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x05, 0x63,
};

[[nodiscard]] tr_message_stream_encryption::DH::key_bigend_t mod_exp_openssl(
    BIGNUM const* base,
    tr_message_stream_encryption::DH::private_key_bigend_t const& exp_bytes)
{
    auto out = tr_message_stream_encryption::DH::key_bigend_t{};
    auto const exp = BnPtr{ BN_bin2bn(reinterpret_cast<unsigned char const*>(std::data(exp_bytes)), std::size(exp_bytes), nullptr) };
    auto const mod = BnPtr{ BN_bin2bn(std::data(PrimeBytes), std::size(PrimeBytes), nullptr) };
    auto const res = BnPtr{ BN_new() };
    auto const ctx = BnCtxPtr{ BN_CTX_new() };

    if (base != nullptr && exp != nullptr && mod != nullptr && res != nullptr && ctx != nullptr &&
        BN_mod_exp(res.get(), base, exp.get(), mod.get(), ctx.get()) == 1)
    {
        [[maybe_unused]] auto const written = BN_bn2binpad(
            res.get(),
            reinterpret_cast<unsigned char*>(std::data(out)),
            std::size(out));
        TR_ASSERT(written == static_cast<int>(std::size(out)));
    }

    return out;
}

#else

namespace wi
{
// clang-format off: compatibility with #ifdef
using key_t = math::wide_integer::uintwide_t<
    tr_message_stream_encryption::DH::KeySize * std::numeric_limits<unsigned char>::digits
#ifdef WIDE_INTEGER_HAS_LIMB_TYPE_UINT64
    , uint64_t
#endif
    >;
// clang-format on

using private_key_t = math::wide_integer::uintwide_t<
    tr_message_stream_encryption::DH::PrivateKeySize * std::numeric_limits<unsigned char>::digits>;

template<typename UIntWide>
auto import_bits(std::array<std::byte, UIntWide::my_width2 / std::numeric_limits<uint8_t>::digits> const& bigend_bin)
{
    auto ret = UIntWide{};
    static_assert(sizeof(UIntWide) == sizeof(bigend_bin));

    for (auto const walk : bigend_bin)
    {
        ret <<= 8;
        ret += static_cast<uint8_t>(walk);
    }

    return ret;
}

template<typename UIntWide>
auto export_bits(UIntWide i)
{
    auto ret = std::array<std::byte, UIntWide::my_width2 / std::numeric_limits<uint8_t>::digits>{};

    for (auto& walk : ret | std::views::reverse)
    {
        walk = std::byte(static_cast<uint8_t>(i & 0xFF));
        i >>= 8;
    }

    return ret;
}

auto constexpr Generator = wi::key_t{ 2U };
// NOLINTBEGIN(readability-identifier-naming)
auto PRIME_CONSTEXPR Prime = wi::key_t{
    "0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A36210000000000090563"
};
// NOLINTEND(readability-identifier-naming)

} // namespace wi

#endif
} // namespace

namespace tr_message_stream_encryption
{

// --- DH

[[nodiscard]] DH::private_key_bigend_t DH::randomPrivateKey() noexcept
{
    return tr_rand_obj<DH::private_key_bigend_t>();
}

DH::key_bigend_t DH::publicKey() noexcept
{
    if (public_key_ == key_bigend_t{})
    {
#ifdef WITH_OPENSSL
        auto const gen = BnPtr{ BN_new() };
        if (gen != nullptr && BN_set_word(gen.get(), 2U) == 1)
        {
            public_key_ = mod_exp_openssl(gen.get(), private_key_);
        }
#else
        auto const private_key_wi = wi::import_bits<wi::private_key_t>(private_key_);
        auto const public_key_wi = math::wide_integer::powm(wi::Generator, private_key_wi, wi::Prime);
        public_key_ = wi::export_bits(public_key_wi);
#endif
    }

    return public_key_;
}

void DH::setPeerPublicKey(key_bigend_t const& peer_public_key)
{
#ifdef WITH_OPENSSL
    auto const peer_pub = BnPtr{
        BN_bin2bn(reinterpret_cast<unsigned char const*>(std::data(peer_public_key)), std::size(peer_public_key), nullptr)
    };
    secret_ = mod_exp_openssl(peer_pub.get(), private_key_);
#else
    auto const secret = math::wide_integer::powm(
        wi::import_bits<wi::key_t>(peer_public_key),
        wi::import_bits<wi::private_key_t>(private_key_),
        wi::Prime);
    secret_ = wi::export_bits(secret);
#endif
}

// --- Filter

void Filter::decrypt_init(bool is_incoming, DH const& dh, tr_sha1_digest_t const& info_hash)
{
    auto const key = is_incoming ? "keyA"sv : "keyB"sv;
    auto const buf = tr_sha1::digest(key, dh.secret(), info_hash);
    dec_active_ = true;
    dec_key_.init(std::data(buf), std::size(buf));
    dec_key_.discard(1024);
}

void Filter::encrypt_init(bool is_incoming, DH const& dh, tr_sha1_digest_t const& info_hash)
{
    auto const key = is_incoming ? "keyB"sv : "keyA"sv;
    auto const buf = tr_sha1::digest(key, dh.secret(), info_hash);
    enc_active_ = true;
    enc_key_.init(std::data(buf), std::size(buf));
    enc_key_.discard(1024);
}

} // namespace tr_message_stream_encryption
