#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using Clock = std::chrono::steady_clock;
using namespace std::literals;

namespace
{
constexpr uint32_t BlockSize = 16384U;
constexpr size_t MaxInFlight = 128U;
constexpr int SockBufBytes = 4 * 1024 * 1024;

// Standard 768-bit Oakley Group 1 prime used by MSE/PE.
constexpr std::array<unsigned char, 96> MsePrimeBytes = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x3A, 0x36, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x05, 0x63,
};

std::atomic<bool> g_stop{ false };

void on_signal(int)
{
    g_stop.store(true);
}

void install_signal_handlers()
{
    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; // Leave SA_RESTART clear so SIGINT/SIGTERM interrupts blocking socket calls.
    ::sigaction(SIGINT, &sa, nullptr);
    ::sigaction(SIGTERM, &sa, nullptr);
    std::signal(SIGPIPE, SIG_IGN);
}

uint16_t read_be16(uint8_t const* p)
{
    return static_cast<uint16_t>((uint16_t{ p[0] } << 8U) | uint16_t{ p[1] });
}

uint32_t read_be32(uint8_t const* p)
{
    return (uint32_t{ p[0] } << 24U) | (uint32_t{ p[1] } << 16U) | (uint32_t{ p[2] } << 8U) | uint32_t{ p[3] };
}

void write_be16(uint8_t* p, uint16_t v)
{
    p[0] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[1] = static_cast<uint8_t>(v & 0xFFU);
}

void write_be32(uint8_t* p, uint32_t v)
{
    p[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
}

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

struct EvpMdCtxDeleter
{
    void operator()(EVP_MD_CTX* ctx) const noexcept
    {
        EVP_MD_CTX_free(ctx);
    }
};

using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

class Rc4
{
public:
    void init(uint8_t const* key, size_t len)
    {
        for (size_t i = 0; i < 256U; ++i)
        {
            s_[i] = static_cast<uint8_t>(i);
        }
        uint8_t j = 0;
        for (size_t i = 0; i < 256U; ++i)
        {
            j = static_cast<uint8_t>(j + s_[i] + key[i % len]);
            std::swap(s_[i], s_[j]);
        }
        i_ = 0;
        j_ = 0;
    }

    void discard(size_t count)
    {
        auto* s = s_.data();
        auto i = i_;
        auto j = j_;
        while (count-- > 0U)
        {
            i = static_cast<uint8_t>(i + 1U);
            j = static_cast<uint8_t>(j + s[i]);
            std::swap(s[i], s[j]);
        }
        i_ = i;
        j_ = j;
    }

    void process(uint8_t const* src, size_t len, uint8_t* dst)
    {
        auto* s = s_.data();
        auto i = i_;
        auto j = j_;
        for (size_t k = 0; k < len; ++k)
        {
            i = static_cast<uint8_t>(i + 1U);
            j = static_cast<uint8_t>(j + s[i]);
            auto const si = s[i];
            auto const sj = s[j];
            s[i] = sj;
            s[j] = si;
            dst[k] = src[k] ^ s[static_cast<uint8_t>(si + sj)];
        }
        i_ = i;
        j_ = j;
    }

private:
    std::array<uint8_t, 256> s_{};
    uint8_t i_ = 0;
    uint8_t j_ = 0;
};

std::array<uint8_t, 20> sha1_parts(std::initializer_list<std::pair<void const*, size_t>> parts)
{
    auto ctx = EvpMdCtxPtr{ EVP_MD_CTX_new() };
    std::array<uint8_t, 20> digest{};
    unsigned int out_len = 0;
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha1(), nullptr) != 1)
    {
        std::abort();
    }
    for (auto const& [ptr, len] : parts)
    {
        if (EVP_DigestUpdate(ctx.get(), ptr, len) != 1)
        {
            std::abort();
        }
    }
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &out_len) != 1 || out_len != digest.size())
    {
        std::abort();
    }
    return digest;
}

std::array<uint8_t, 96> dh_mod_exp(BIGNUM const* base, uint8_t const* exp_bytes, size_t exp_len)
{
    std::array<uint8_t, 96> out{};
    auto const exp = BnPtr{ BN_bin2bn(exp_bytes, static_cast<int>(exp_len), nullptr) };
    auto const mod = BnPtr{ BN_bin2bn(MsePrimeBytes.data(), static_cast<int>(MsePrimeBytes.size()), nullptr) };
    auto const res = BnPtr{ BN_new() };
    auto const ctx = BnCtxPtr{ BN_CTX_new() };
    if (base && exp && mod && res && ctx && BN_mod_exp(res.get(), base, exp.get(), mod.get(), ctx.get()) == 1)
    {
        BN_bn2binpad(res.get(), out.data(), static_cast<int>(out.size()));
    }
    return out;
}

bool raw_read_some(int fd, uint8_t* buf, size_t cap, size_t& got)
{
    got = 0;
    while (!g_stop.load(std::memory_order_relaxed))
    {
        auto const r = ::recv(fd, buf, cap, 0);
        if (r == 0)
        {
            return false;
        }
        if (r < 0)
        {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            {
                continue;
            }
            return false;
        }
        got = static_cast<size_t>(r);
        return true;
    }
    return false;
}

bool raw_write_all(int fd, void const* buf, size_t n)
{
    auto const* p = static_cast<uint8_t const*>(buf);
    size_t sent = 0;
    while (sent < n && !g_stop.load(std::memory_order_relaxed))
    {
        auto const w = ::send(fd, p + sent, n - sent, MSG_NOSIGNAL);
        if (w < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return false;
        }
        if (w == 0)
        {
            return false;
        }
        sent += static_cast<size_t>(w);
    }
    return sent == n;
}

bool raw_writev_all(int fd, void const* hdr, size_t hdr_len, void const* body, size_t body_len)
{
    struct iovec iov[2];
    iov[0].iov_base = const_cast<void*>(hdr);
    iov[0].iov_len = hdr_len;
    iov[1].iov_base = const_cast<void*>(body);
    iov[1].iov_len = body_len;

    while ((iov[0].iov_len > 0 || iov[1].iov_len > 0) && !g_stop.load(std::memory_order_relaxed))
    {
        auto const n_iov = iov[0].iov_len > 0 ? 2 : 1;
        auto const* cur = iov[0].iov_len > 0 ? &iov[0] : &iov[1];
        auto const w = ::writev(fd, cur, n_iov);
        if (w < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return false;
        }
        if (w == 0)
        {
            return false;
        }
        auto rem = static_cast<size_t>(w);
        if (iov[0].iov_len > 0)
        {
            auto const take = std::min(rem, iov[0].iov_len);
            iov[0].iov_base = static_cast<uint8_t*>(iov[0].iov_base) + take;
            iov[0].iov_len -= take;
            rem -= take;
        }
        if (rem > 0 && iov[1].iov_len > 0)
        {
            auto const take = std::min(rem, iov[1].iov_len);
            iov[1].iov_base = static_cast<uint8_t*>(iov[1].iov_base) + take;
            iov[1].iov_len -= take;
        }
    }
    return iov[0].iov_len == 0 && iov[1].iov_len == 0;
}

class ConnStream
{
public:
    explicit ConnStream(int fd)
        : fd_{ fd }
    {
    }

    ~ConnStream()
    {
        if (fd_ >= 0)
        {
            ::close(fd_);
        }
    }

    ConnStream(ConnStream const&) = delete;
    ConnStream& operator=(ConnStream const&) = delete;

    void enable_crypto(Rc4 const& enc, Rc4 const& dec)
    {
        enc_ = enc;
        dec_ = dec;
        encrypted_ = true;
    }

    bool read_raw_exact(void* dst, size_t n)
    {
        auto* p = static_cast<uint8_t*>(dst);
        size_t got = 0;
        if (rx_pos_ < rx_buf_.size())
        {
            auto const take = std::min(n, rx_buf_.size() - rx_pos_);
            std::memcpy(p, rx_buf_.data() + rx_pos_, take);
            rx_pos_ += take;
            got += take;
            if (rx_pos_ == rx_buf_.size())
            {
                rx_buf_.clear();
                rx_pos_ = 0;
            }
        }
        while (got < n)
        {
            size_t chunk = 0;
            if (!raw_read_some(fd_, p + got, n - got, chunk))
            {
                return false;
            }
            got += chunk;
        }
        return true;
    }

    bool read_exact(void* dst, size_t n)
    {
        if (!read_raw_exact(dst, n))
        {
            return false;
        }
        if (encrypted_)
        {
            dec_.process(static_cast<uint8_t*>(dst), n, static_cast<uint8_t*>(dst));
        }
        return true;
    }

    bool drain_bytes(size_t n, std::vector<uint8_t>& scratch)
    {
        size_t left = n;
        while (left > 0U)
        {
            auto const chunk = std::min(left, scratch.size());
            if (!read_exact(scratch.data(), chunk))
            {
                return false;
            }
            left -= chunk;
        }
        return true;
    }

    bool write_raw(void const* src, size_t n) const
    {
        return raw_write_all(fd_, src, n);
    }

    bool write_all(void const* src, size_t n)
    {
        if (!encrypted_)
        {
            return raw_write_all(fd_, src, n);
        }
        tx_buf_.resize(n);
        enc_.process(static_cast<uint8_t const*>(src), n, tx_buf_.data());
        return raw_write_all(fd_, tx_buf_.data(), n);
    }

    bool write_piece(void const* hdr, size_t hdr_len, void const* body, size_t body_len)
    {
        if (!encrypted_)
        {
            return raw_writev_all(fd_, hdr, hdr_len, body, body_len);
        }
        tx_buf_.resize(hdr_len + body_len);
        enc_.process(static_cast<uint8_t const*>(hdr), hdr_len, tx_buf_.data());
        enc_.process(static_cast<uint8_t const*>(body), body_len, tx_buf_.data() + hdr_len);
        return raw_write_all(fd_, tx_buf_.data(), tx_buf_.size());
    }

    bool scan_for_bytes(std::array<uint8_t, 8> const& needle, size_t max_bytes)
    {
        // Scans plaintext PadB followed by encrypted VC, preserving any trailing bytes in rx_buf_.
        std::vector<uint8_t> tmp(1024U);
        for (;;)
        {
            auto const avail = rx_buf_.size() - rx_pos_;
            auto const search_len = std::min(avail, max_bytes);
            auto const begin = rx_buf_.begin() + static_cast<ptrdiff_t>(rx_pos_);
            auto const search_end = begin + static_cast<ptrdiff_t>(search_len);
            auto const it = std::search(begin, search_end, needle.begin(), needle.end());
            if (it != search_end)
            {
                rx_pos_ = static_cast<size_t>((it - rx_buf_.begin()) + static_cast<ptrdiff_t>(needle.size()));
                if (rx_pos_ == rx_buf_.size())
                {
                    rx_buf_.clear();
                    rx_pos_ = 0;
                }
                return true;
            }
            if (avail >= max_bytes)
            {
                return false;
            }
            size_t got = 0;
            if (!raw_read_some(fd_, tmp.data(), tmp.size(), got))
            {
                return false;
            }
            rx_buf_.insert(rx_buf_.end(), tmp.begin(), tmp.begin() + static_cast<ptrdiff_t>(got));
        }
    }

private:
    int fd_ = -1;
    bool encrypted_ = false;
    Rc4 enc_;
    Rc4 dec_;
    std::vector<uint8_t> rx_buf_;
    size_t rx_pos_ = 0;
    std::vector<uint8_t> tx_buf_;
};

std::array<uint8_t, 20> parse_hex20(std::string const& hex)
{
    if (hex.size() != 40U)
    {
        std::fprintf(stderr, "infohash-hex must be 40 chars\n");
        std::exit(2);
    }
    std::array<uint8_t, 20> out{};
    for (size_t i = 0; i < 20U; ++i)
    {
        unsigned int byte = 0;
        if (std::sscanf(hex.c_str() + i * 2U, "%2x", &byte) != 1)
        {
            std::fprintf(stderr, "invalid hex\n");
            std::exit(2);
        }
        out[i] = static_cast<uint8_t>(byte);
    }
    return out;
}

void set_rcv_timeout_ms(int fd, int ms)
{
    struct timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

int connect_peer(uint16_t port, int src_last_octet)
{
    auto const deadline = Clock::now() + std::chrono::seconds(5);
    while (!g_stop.load(std::memory_order_relaxed) && Clock::now() < deadline)
    {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0)
        {
            return -1;
        }
        int one = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        int buf = SockBufBytes;
        ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
        set_rcv_timeout_ms(fd, 100);

        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl((127U << 24U) | static_cast<uint32_t>(src_last_octet));
        local.sin_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0)
        {
            std::perror("bind");
            ::close(fd);
            return -1;
        }

        sockaddr_in remote{};
        remote.sin_family = AF_INET;
        remote.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        remote.sin_port = htons(port);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&remote), sizeof(remote)) == 0)
        {
            return fd;
        }
        ::close(fd);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return -1;
}

std::array<uint8_t, 68> make_bt_handshake(std::array<uint8_t, 20> const& ih, int src_octet)
{
    std::array<uint8_t, 68> hs{};
    hs[0] = 19;
    std::memcpy(hs.data() + 1, "BitTorrent protocol", 19);
    std::memcpy(hs.data() + 28, ih.data(), 20);
    char peer_id[21]{};
    std::snprintf(peer_id, sizeof(peer_id), "-BT0001-PEER%08d", src_octet);
    std::memcpy(hs.data() + 48, peer_id, 20);
    return hs;
}

bool do_mse_handshake(ConnStream& conn, std::array<uint8_t, 20> const& ih, int src_octet)
{
    std::array<uint8_t, 20> priv{};
    if (RAND_bytes(priv.data(), static_cast<int>(priv.size())) != 1)
    {
        return false;
    }

    auto const gen = BnPtr{ BN_new() };
    if (!gen || BN_set_word(gen.get(), 2U) != 1)
    {
        return false;
    }
    auto const ya = dh_mod_exp(gen.get(), priv.data(), priv.size());
    if (!conn.write_raw(ya.data(), ya.size()))
    {
        return false;
    }

    std::array<uint8_t, 96> yb{};
    if (!conn.read_raw_exact(yb.data(), yb.size()))
    {
        return false;
    }

    auto const yb_bn = BnPtr{ BN_bin2bn(yb.data(), static_cast<int>(yb.size()), nullptr) };
    if (!yb_bn)
    {
        return false;
    }
    auto const secret = dh_mod_exp(yb_bn.get(), priv.data(), priv.size());

    auto const key_a = sha1_parts({ { "keyA", 4 }, { secret.data(), secret.size() }, { ih.data(), ih.size() } });
    auto const key_b = sha1_parts({ { "keyB", 4 }, { secret.data(), secret.size() }, { ih.data(), ih.size() } });

    Rc4 enc;
    enc.init(key_a.data(), key_a.size());
    enc.discard(1024U);

    Rc4 dec;
    dec.init(key_b.data(), key_b.size());
    dec.discard(1024U);

    auto const req1 = sha1_parts({ { "req1", 4 }, { secret.data(), secret.size() } });
    auto const req2 = sha1_parts({ { "req2", 4 }, { ih.data(), ih.size() } });
    auto const req3 = sha1_parts({ { "req3", 4 }, { secret.data(), secret.size() } });
    std::array<uint8_t, 20> xored{};
    for (size_t i = 0; i < 20U; ++i)
    {
        xored[i] = static_cast<uint8_t>(req2[i] ^ req3[i]);
    }

    auto const bt_hs = make_bt_handshake(ih, src_octet);
    std::array<uint8_t, 8 + 4 + 2 + 2 + 68> plain_tail{};
    write_be32(plain_tail.data() + 8, 0x02U); // crypto_provide = RC4
    write_be16(plain_tail.data() + 12, 0U);   // len(PadC) = 0
    write_be16(plain_tail.data() + 14, 68U);  // len(IA) = 68
    std::memcpy(plain_tail.data() + 16, bt_hs.data(), bt_hs.size());

    std::array<uint8_t, 8 + 4 + 2 + 2 + 68> enc_tail{};
    enc.process(plain_tail.data(), plain_tail.size(), enc_tail.data());

    std::array<uint8_t, 20 + 20 + sizeof(enc_tail)> pkt{};
    std::memcpy(pkt.data(), req1.data(), 20);
    std::memcpy(pkt.data() + 20, xored.data(), 20);
    std::memcpy(pkt.data() + 40, enc_tail.data(), enc_tail.size());
    if (!conn.write_raw(pkt.data(), pkt.size()))
    {
        return false;
    }

    // Locate ENCRYPT_B(VC) after optional plaintext PadB (up to 512 bytes).
    std::array<uint8_t, 8> zeros{};
    std::array<uint8_t, 8> vc_needle{};
    auto dec_peek = dec;
    dec_peek.process(zeros.data(), zeros.size(), vc_needle.data());
    if (!conn.scan_for_bytes(vc_needle, 512U + 8U))
    {
        return false;
    }
    dec.discard(8U);
    conn.enable_crypto(enc, dec);

    std::array<uint8_t, 6> sel_and_pad{};
    if (!conn.read_exact(sel_and_pad.data(), sel_and_pad.size()))
    {
        return false;
    }
    if (read_be32(sel_and_pad.data()) != 0x02U)
    {
        return false;
    }
    auto const pad_d_len = read_be16(sel_and_pad.data() + 4);
    std::vector<uint8_t> scratch(512U);
    if (pad_d_len > 0U && !conn.drain_bytes(pad_d_len, scratch))
    {
        return false;
    }

    std::array<uint8_t, 68> reply{};
    if (!conn.read_exact(reply.data(), reply.size()))
    {
        return false;
    }
    return reply[0] == 19 && std::memcmp(reply.data() + 1, "BitTorrent protocol", 19) == 0 &&
        std::memcmp(reply.data() + 28, ih.data(), 20) == 0;
}

bool do_handshake(ConnStream& conn, std::array<uint8_t, 20> const& ih, int src_octet, bool encrypt)
{
    if (encrypt)
    {
        return do_mse_handshake(conn, ih, src_octet);
    }
    auto const hs = make_bt_handshake(ih, src_octet);
    if (!conn.write_all(hs.data(), hs.size()))
    {
        return false;
    }
    std::array<uint8_t, 68> reply{};
    if (!conn.read_exact(reply.data(), reply.size()))
    {
        return false;
    }
    return reply[0] == 19 && std::memcmp(reply.data() + 1, "BitTorrent protocol", 19) == 0 &&
        std::memcmp(reply.data() + 28, ih.data(), 20) == 0;
}

struct BlockReq
{
    uint32_t index;
    uint32_t begin;
    uint32_t length;
};

struct LeechShared
{
    std::atomic<uint64_t> next_block{ 0 };
    std::atomic<uint64_t> total_received{ 0 };
    std::mutex retry_mu;
    std::deque<BlockReq> retries;
};

void run_seed_thread(
    uint16_t port,
    int src_octet,
    std::array<uint8_t, 20> ih,
    uint8_t const* mapped,
    uint64_t file_size,
    uint32_t piece_size,
    uint32_t num_pieces,
    bool encrypt)
{
    int fd = connect_peer(port, src_octet);
    if (fd < 0)
    {
        return;
    }
    ConnStream conn{ fd };
    if (!do_handshake(conn, ih, src_octet, encrypt))
    {
        std::fprintf(stderr, "seed handshake failed (octet=%d encrypt=%d)\n", src_octet, encrypt ? 1 : 0);
        return;
    }

    size_t const bf_bytes = (num_pieces + 7U) / 8U;
    std::vector<uint8_t> bf_msg(5U + bf_bytes, 0xFFU);
    write_be32(bf_msg.data(), static_cast<uint32_t>(1U + bf_bytes));
    bf_msg[4] = 5;
    if (uint32_t rem = num_pieces % 8U; rem != 0U)
    {
        bf_msg.back() = static_cast<uint8_t>(0xFFU << (8U - rem));
    }
    if (!conn.write_all(bf_msg.data(), bf_msg.size()))
    {
        return;
    }

    uint8_t unchoke[5] = { 0, 0, 0, 1, 1 };
    if (!conn.write_all(unchoke, sizeof(unchoke)))
    {
        return;
    }

    std::vector<uint8_t> scratch(65536U);
    uint8_t len_buf[4]{};
    uint8_t req_buf[12]{};
    uint8_t piece_hdr[13]{};

    while (!g_stop.load(std::memory_order_relaxed))
    {
        if (!conn.read_exact(len_buf, 4))
        {
            break;
        }
        uint32_t const msg_len = read_be32(len_buf);
        if (msg_len == 0U)
        {
            continue;
        }
        uint8_t msg_id = 0;
        if (!conn.read_exact(&msg_id, 1))
        {
            break;
        }
        if (msg_id == 6U && msg_len == 13U)
        {
            if (!conn.read_exact(req_buf, 12))
            {
                break;
            }
            uint32_t const idx = read_be32(req_buf);
            uint32_t const begin = read_be32(req_buf + 4);
            uint32_t const length = read_be32(req_buf + 8);
            uint64_t const offset = uint64_t{ idx } * piece_size + begin;
            if (idx >= num_pieces || offset + length > file_size)
            {
                break;
            }
            write_be32(piece_hdr, 9U + length);
            piece_hdr[4] = 7;
            write_be32(piece_hdr + 5, idx);
            write_be32(piece_hdr + 9, begin);
            if (!conn.write_piece(piece_hdr, sizeof(piece_hdr), mapped + offset, length))
            {
                break;
            }
        }
        else if (msg_len > 1U)
        {
            if (!conn.drain_bytes(msg_len - 1U, scratch))
            {
                break;
            }
        }
    }
}

void return_in_flight(LeechShared& shared, std::deque<BlockReq>& in_flight)
{
    if (in_flight.empty())
    {
        return;
    }
    auto const lock = std::scoped_lock{ shared.retry_mu };
    for (auto const& req : in_flight)
    {
        shared.retries.push_back(req);
    }
    in_flight.clear();
}

void remove_in_flight(std::deque<BlockReq>& in_flight, uint32_t idx, uint32_t begin)
{
    for (auto it = in_flight.begin(); it != in_flight.end(); ++it)
    {
        if (it->index == idx && it->begin == begin)
        {
            in_flight.erase(it);
            return;
        }
    }
}

void run_leech_thread(
    uint16_t port,
    int src_octet,
    std::array<uint8_t, 20> ih,
    uint64_t file_size,
    uint32_t piece_size,
    uint64_t total_blocks,
    bool encrypt,
    LeechShared& shared)
{
    int fd = connect_peer(port, src_octet);
    if (fd < 0)
    {
        return;
    }
    ConnStream conn{ fd };
    if (!do_handshake(conn, ih, src_octet, encrypt))
    {
        std::fprintf(stderr, "leech handshake failed (octet=%d encrypt=%d)\n", src_octet, encrypt ? 1 : 0);
        return;
    }

    uint8_t interested[5] = { 0, 0, 0, 1, 2 };
    if (!conn.write_all(interested, sizeof(interested)))
    {
        return;
    }

    uint32_t const blocks_per_piece = (piece_size + BlockSize - 1U) / BlockSize;
    bool unchoked = false;
    std::deque<BlockReq> in_flight;
    std::vector<uint8_t> scratch(65536U);
    uint8_t len_buf[4]{};
    uint8_t hdr_buf[12]{};

    auto const send_requests = [&]() -> bool
    {
        while (unchoked && in_flight.size() < MaxInFlight && !g_stop.load(std::memory_order_relaxed))
        {
            BlockReq req{};
            bool have_req = false;
            {
                auto const lock = std::scoped_lock{ shared.retry_mu };
                if (!shared.retries.empty())
                {
                    req = shared.retries.front();
                    shared.retries.pop_front();
                    have_req = true;
                }
            }
            if (!have_req)
            {
                uint64_t const b = shared.next_block.fetch_add(1U, std::memory_order_relaxed);
                if (b >= total_blocks)
                {
                    break;
                }
                req.index = static_cast<uint32_t>(b / blocks_per_piece);
                req.begin = static_cast<uint32_t>((b % blocks_per_piece) * BlockSize);
                uint64_t const abs_off = uint64_t{ req.index } * piece_size + req.begin;
                uint64_t const piece_end = std::min<uint64_t>(file_size, uint64_t{ req.index + 1U } * piece_size);
                req.length = static_cast<uint32_t>(std::min<uint64_t>(BlockSize, piece_end - abs_off));
            }

            uint8_t msg[17]{};
            write_be32(msg, 13U);
            msg[4] = 6;
            write_be32(msg + 5, req.index);
            write_be32(msg + 9, req.begin);
            write_be32(msg + 13, req.length);
            if (!conn.write_all(msg, sizeof(msg)))
            {
                auto const lock = std::scoped_lock{ shared.retry_mu };
                shared.retries.push_back(req);
                return false;
            }
            in_flight.push_back(req);
        }
        return true;
    };

    while (!g_stop.load(std::memory_order_relaxed))
    {
        if (shared.total_received.load(std::memory_order_relaxed) >= file_size)
        {
            g_stop.store(true, std::memory_order_relaxed);
            break;
        }
        if (!conn.read_exact(len_buf, 4))
        {
            break;
        }
        uint32_t const msg_len = read_be32(len_buf);
        if (msg_len == 0U)
        {
            continue;
        }
        uint8_t msg_id = 0;
        if (!conn.read_exact(&msg_id, 1))
        {
            break;
        }
        if (msg_id == 0U && msg_len == 1U)
        {
            unchoked = false;
            return_in_flight(shared, in_flight);
        }
        else if (msg_id == 1U && msg_len == 1U)
        {
            unchoked = true;
            if (!send_requests())
            {
                break;
            }
        }
        else if (msg_id == 7U && msg_len >= 9U)
        {
            if (!conn.read_exact(hdr_buf, 8))
            {
                break;
            }
            uint32_t const idx = read_be32(hdr_buf);
            uint32_t const begin = read_be32(hdr_buf + 4);
            uint32_t const payload_len = msg_len - 9U;
            if (!conn.drain_bytes(payload_len, scratch))
            {
                break;
            }
            remove_in_flight(in_flight, idx, begin);
            auto const got = shared.total_received.fetch_add(payload_len, std::memory_order_relaxed) + payload_len;
            if (got >= file_size)
            {
                g_stop.store(true, std::memory_order_relaxed);
                break;
            }
            if (!send_requests())
            {
                break;
            }
        }
        else if (msg_id == 16U && msg_len == 13U)
        {
            if (!conn.read_exact(hdr_buf, 12))
            {
                break;
            }
            uint32_t const idx = read_be32(hdr_buf);
            uint32_t const begin = read_be32(hdr_buf + 4);
            uint32_t const length = read_be32(hdr_buf + 8);
            remove_in_flight(in_flight, idx, begin);
            {
                auto const lock = std::scoped_lock{ shared.retry_mu };
                shared.retries.push_back({ idx, begin, length });
            }
            if (!send_requests())
            {
                break;
            }
        }
        else if (msg_len > 1U)
        {
            if (!conn.drain_bytes(msg_len - 1U, scratch))
            {
                break;
            }
        }
    }

    if (shared.total_received.load(std::memory_order_relaxed) < file_size)
    {
        return_in_flight(shared, in_flight);
    }
}

} // namespace

int main(int argc, char** argv)
{
    install_signal_handlers();

    std::string mode;
    uint16_t port = 0;
    std::string ih_hex;
    std::string file_path;
    uint64_t file_size_arg = 0;
    uint32_t piece_size = 2U * 1024U * 1024U;
    int peers = 4;
    int ip_start = 2;
    bool encrypt = false;

    for (int i = 1; i < argc; ++i)
    {
        std::string arg = argv[i];
        auto val = [&](char const* prefix) -> char const*
        {
            auto const n = std::strlen(prefix);
            return arg.rfind(prefix, 0) == 0 ? arg.c_str() + n : nullptr;
        };
        if (auto const* v = val("--mode="))
        {
            mode = v;
        }
        else if (auto const* v = val("--port="))
        {
            port = static_cast<uint16_t>(std::atoi(v));
        }
        else if (auto const* v = val("--infohash-hex="))
        {
            ih_hex = v;
        }
        else if (auto const* v = val("--file="))
        {
            file_path = v;
        }
        else if (auto const* v = val("--size="))
        {
            file_size_arg = std::strtoull(v, nullptr, 10);
        }
        else if (auto const* v = val("--piece-size="))
        {
            piece_size = static_cast<uint32_t>(std::strtoul(v, nullptr, 10));
        }
        else if (auto const* v = val("--peers="))
        {
            peers = std::atoi(v);
        }
        else if (auto const* v = val("--ip-start="))
        {
            ip_start = std::atoi(v);
        }
        else if (arg == "--encrypt")
        {
            encrypt = true;
        }
    }

    if (mode.empty() || port == 0 || ih_hex.empty())
    {
        std::fprintf(
            stderr,
            "usage: bt-peer --mode=seed|leech --port=P --infohash-hex=H [--file=F|--size=S] --piece-size=PS --peers=N --ip-start=K [--encrypt]\n");
        return 2;
    }

    auto const ih = parse_hex20(ih_hex);

    if (mode == "seed")
    {
        int fd = ::open(file_path.c_str(), O_RDONLY);
        if (fd < 0)
        {
            std::perror("open");
            return 1;
        }
        struct stat st{};
        if (::fstat(fd, &st) != 0)
        {
            std::perror("fstat");
            ::close(fd);
            return 1;
        }
        uint64_t const file_size = static_cast<uint64_t>(st.st_size);
        void* p = ::mmap(nullptr, file_size, PROT_READ, MAP_PRIVATE | MAP_POPULATE, fd, 0);
        ::close(fd);
        if (p == MAP_FAILED)
        {
            std::perror("mmap");
            return 1;
        }
        auto const* mapped = static_cast<uint8_t const*>(p);
        uint32_t const num_pieces = static_cast<uint32_t>((file_size + piece_size - 1U) / piece_size);

        std::vector<std::thread> threads;
        threads.reserve(static_cast<size_t>(peers));
        for (int i = 0; i < peers; ++i)
        {
            threads.emplace_back(run_seed_thread, port, ip_start + i, ih, mapped, file_size, piece_size, num_pieces, encrypt);
        }
        for (auto& t : threads)
        {
            t.join();
        }
        ::munmap(p, file_size);
        return 0;
    }

    if (mode == "leech")
    {
        if (file_size_arg == 0)
        {
            std::fprintf(stderr, "leech mode requires --size=BYTES\n");
            return 2;
        }
        uint32_t const num_pieces = static_cast<uint32_t>((file_size_arg + piece_size - 1U) / piece_size);
        uint64_t total_blocks = 0;
        for (uint32_t p = 0; p < num_pieces; ++p)
        {
            uint64_t const p_end = std::min<uint64_t>(file_size_arg, uint64_t{ p + 1U } * piece_size);
            uint64_t const p_len = p_end - uint64_t{ p } * piece_size;
            total_blocks += (p_len + BlockSize - 1U) / BlockSize;
        }

        LeechShared shared;
        auto const t0 = Clock::now();

        std::vector<std::thread> threads;
        threads.reserve(static_cast<size_t>(peers));
        for (int i = 0; i < peers; ++i)
        {
            threads.emplace_back(
                run_leech_thread,
                port,
                ip_start + i,
                ih,
                file_size_arg,
                piece_size,
                total_blocks,
                encrypt,
                std::ref(shared));
        }
        for (auto& t : threads)
        {
            t.join();
        }
        auto const t1 = Clock::now();
        double const ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        double const mib = static_cast<double>(shared.total_received.load()) / (1024.0 * 1024.0);
        double const mib_s = ms > 0.0 ? mib / (ms / 1000.0) : 0.0;
        std::printf(
            "LEECH_DONE bytes=%llu elapsed_ms=%.2f mib_s=%.2f\n",
            static_cast<unsigned long long>(shared.total_received.load()),
            ms,
            mib_s);
        std::fflush(stdout);
        return shared.total_received.load() >= file_size_arg ? 0 : 1;
    }

    std::fprintf(stderr, "unknown mode: %s\n", mode.c_str());
    return 2;
}
