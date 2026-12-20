// This file Copyright (C) 2013-2026 Mnemosyne LLC.
// It may be used under GPLv2 (SPDX: GPL-2.0-only), GPLv3 (SPDX: GPL-3.0-only),
// or any future license endorsed by Mnemosyne LLC.
// License text can be found in the licenses/ folder.

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#endif

#include <event2/util.h>

#include <gtest/gtest.h>

#include <libtransmission/transmission.h>

#include <libtransmission/crypto-utils.h>
#include <libtransmission/handshake.h>
#include <libtransmission/local-data.h>
#include <libtransmission/net.h>
#include <libtransmission/peer-io.h>
#include <libtransmission/peer-mgr.h>
#include <libtransmission/peer-mse.h>
#include <libtransmission/peer-msgs.h>
#include <libtransmission/peer-socket-tcp.h>
#include <libtransmission/session.h>
#include <libtransmission/string-utils.h>
#include <libtransmission/torrent.h>
#include <libtransmission/tr-assert.h>
#include <libtransmission/tr-macros.h>
#include <libtransmission/utils.h>

#include "test-fixtures.h"

using namespace std::literals;

#define LOCAL_SOCKETPAIR_AF TR_IF_WIN32(AF_INET, AF_UNIX)

namespace tr::test
{
namespace
{

void write_be16(uint8_t* dst, uint16_t val) noexcept
{
    dst[0] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
    dst[1] = static_cast<uint8_t>(val & 0xFFU);
}

void write_be32(uint8_t* dst, uint32_t val) noexcept
{
    dst[0] = static_cast<uint8_t>((val >> 24U) & 0xFFU);
    dst[1] = static_cast<uint8_t>((val >> 16U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
    dst[3] = static_cast<uint8_t>(val & 0xFFU);
}

uint32_t read_be32(uint8_t const* src) noexcept
{
    return (uint32_t{ src[0] } << 24U) | (uint32_t{ src[1] } << 16U) | (uint32_t{ src[2] } << 8U) | uint32_t{ src[3] };
}

void noop_peer_cb(tr_peerMsgs* /*peer*/, tr_peer_event const& /*event*/, void* /*client_data*/)
{
}

struct WireFrame
{
    uint8_t id = 0;
    std::vector<uint8_t> payload;
};

class PeerMsgsTest : public SessionTest
{
protected:
    static auto constexpr MaxWait = 5s;
    static auto constexpr BlockSize = uint32_t{ 16384U };

    tr_socket_address const peer_addr_{ *tr_address::from_string("127.0.0.1"sv), tr_port::from_host(40000) };

    void runSync(std::function<void()> fn)
    {
        auto done = std::make_shared<std::promise<void>>();
        auto fut = done->get_future();
        session_->run_in_session_thread(
            [fn = std::move(fn), done]()
            {
                fn();
                done->set_value();
            });
        ASSERT_EQ(std::future_status::ready, fut.wait_for(MaxWait));
        fut.get();
    }

    auto makeSocketPair() const
    {
        auto socks = std::array<evutil_socket_t, 2>{ -1, -1 };
        EXPECT_EQ(0, evutil_socketpair(LOCAL_SOCKETPAIR_AF, SOCK_STREAM, 0, std::data(socks))) << tr_strerror(errno);
        EXPECT_EQ(0, evutil_make_socket_nonblocking(socks[0]));
        EXPECT_EQ(0, evutil_make_socket_nonblocking(socks[1]));
        return socks;
    }

    std::pair<std::shared_ptr<tr_peerMsgs>, evutil_socket_t> attachPeer(tr_torrent* tor)
    {
        auto socks = makeSocketPair();
        auto msgs = std::shared_ptr<tr_peerMsgs>{};
        auto peer_id = tr_peerIdInit();

        runSync(
            [&]()
            {
                auto peer_sock = tr_peer_socket_tcp::create(*session_, peer_addr_, static_cast<tr_socket_t>(socks[0]));
                auto io = tr_peerIo::new_incoming(session_, &tor->bandwidth(), std::move(peer_sock));
                io->set_torrent_hash(tor->info_hash());
                auto info = std::make_shared<tr_peer_info>(
                    peer_addr_,
                    uint8_t{ 0U },
                    TR_PEER_FROM_INCOMING,
                    tr_address{},
                    []() { return tr_port::from_host(51413); });
                msgs = tr_peerMsgs::create(*tor, std::move(info), std::move(io), peer_id, &noop_peer_cb, nullptr);
            });

        return { std::move(msgs), socks[1] };
    }

    static bool sendAll(evutil_socket_t sock, void const* data, size_t len, std::chrono::milliseconds timeout = 5000ms)
    {
        auto const* ptr = static_cast<uint8_t const*>(data);
        auto left = len;
        auto const deadline = std::chrono::steady_clock::now() + timeout;
        while (left > 0U && std::chrono::steady_clock::now() < deadline)
        {
            auto const n = send(sock, reinterpret_cast<char const*>(ptr), left, 0);
            if (n > 0)
            {
                ptr += n;
                left -= static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EINTR))
            {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            return false;
        }
        return left == 0U;
    }

    static bool recvExact(evutil_socket_t sock, void* out, size_t len, std::chrono::milliseconds timeout)
    {
        auto* ptr = static_cast<uint8_t*>(out);
        auto left = len;
        auto const deadline = std::chrono::steady_clock::now() + timeout;
        while (left > 0U && std::chrono::steady_clock::now() < deadline)
        {
            auto const n = recv(sock, reinterpret_cast<char*>(ptr), left, 0);
            if (n > 0)
            {
                ptr += n;
                left -= static_cast<size_t>(n);
                continue;
            }
            if (n == 0)
            {
                return false;
            }
            if (errno == EAGAIN || errno == EINTR)
            {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            return false;
        }
        return left == 0U;
    }

    static bool sendInterested(evutil_socket_t sock)
    {
        static constexpr auto Msg = std::array<uint8_t, 5>{ 0, 0, 0, 1, 2 };
        return sendAll(sock, std::data(Msg), std::size(Msg));
    }

    static bool sendRequest(evutil_socket_t sock, uint32_t piece, uint32_t offset, uint32_t length)
    {
        auto msg = std::array<uint8_t, 17>{};
        write_be32(std::data(msg), 13U);
        msg[4] = 6U;
        write_be32(std::data(msg) + 5, piece);
        write_be32(std::data(msg) + 9, offset);
        write_be32(std::data(msg) + 13, length);
        return sendAll(sock, std::data(msg), std::size(msg));
    }

    static std::optional<WireFrame> recvFrame(evutil_socket_t sock, std::chrono::milliseconds timeout)
    {
        auto const deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline)
        {
            auto len_buf = std::array<uint8_t, 4>{};
            auto const remain = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            if (!recvExact(sock, std::data(len_buf), std::size(len_buf), std::max(remain, 1ms)))
            {
                return std::nullopt;
            }

            auto const msg_len = read_be32(std::data(len_buf));
            if (msg_len == 0U)
            {
                continue;
            }

            auto frame = WireFrame{};
            auto const remain_id =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            if (!recvExact(sock, &frame.id, 1U, std::max(remain_id, 1ms)))
            {
                return std::nullopt;
            }

            if (msg_len > 1U)
            {
                frame.payload.resize(msg_len - 1U);
                auto const remain_body =
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
                if (!recvExact(sock, std::data(frame.payload), std::size(frame.payload), std::max(remain_body, 1ms)))
                {
                    return std::nullopt;
                }
            }
            return frame;
        }
        return std::nullopt;
    }
};

class HandshakeMediatorMock final : public tr_handshake::Mediator
{
public:
    explicit HandshakeMediatorMock(tr_session* session)
        : session_{ session }
    {
    }

    [[nodiscard]] std::optional<TorrentInfo> torrent(tr_sha1_digest_t const& info_hash) const override
    {
        if (auto const iter = torrents.find(info_hash); iter != std::end(torrents))
        {
            return iter->second;
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<TorrentInfo> torrent_from_obfuscated(tr_sha1_digest_t const& obfuscated) const override
    {
        for (auto const& [hash, info] : torrents)
        {
            if (obfuscated == tr_sha1::digest("req2"sv, hash))
            {
                return info;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] tr::TimerMaker& timer_maker() override
    {
        return session_->timerMaker();
    }

    [[nodiscard]] bool allows_dht() const override
    {
        return false;
    }

    [[nodiscard]] size_t pad(void* setme, [[maybe_unused]] size_t max_bytes) const override
    {
        TR_ASSERT(max_bytes >= 10U);
        std::fill_n(static_cast<char*>(setme), 10U, '\x55');
        return 10U;
    }

    void set_utp_failed(tr_sha1_digest_t const& /*info_hash*/, tr_socket_address const& /*socket_address*/) override
    {
    }

    tr_session* const session_;
    std::map<tr_sha1_digest_t, TorrentInfo> torrents;
};

} // namespace

TEST_F(PeerMsgsTest, ChokeDropsInFlightUploadReads)
{
    auto* const tor = zeroTorrentInit(ZeroTorrentState::Complete);
    ASSERT_NE(nullptr, tor);
    tr_torrentStartNow(tor);

    auto [msgs, peer_sock] = attachPeer(tor);
    ASSERT_NE(nullptr, msgs);

    runSync(
        [&]()
        {
            msgs->set_choke(false);
            msgs->pulse();
        });

    ASSERT_TRUE(sendInterested(peer_sock));
    ASSERT_TRUE(sendRequest(peer_sock, 0U, 0U, BlockSize));

    auto got_first_piece = false;
    auto const first_deadline = std::chrono::steady_clock::now() + 3s;
    while (!got_first_piece && std::chrono::steady_clock::now() < first_deadline)
    {
        runSync([&]() { msgs->pulse(); });
        auto const frame = recvFrame(peer_sock, 150ms);
        if (!frame)
        {
            continue;
        }
        if (frame->id == 7U)
        {
            ASSERT_EQ(8U + BlockSize, std::size(frame->payload));
            EXPECT_EQ(0U, read_be32(std::data(frame->payload)));
            EXPECT_EQ(0U, read_be32(std::data(frame->payload) + 4));
            EXPECT_TRUE(std::all_of(
                std::begin(frame->payload) + 8,
                std::end(frame->payload),
                [](uint8_t b) { return b == 0U; }));
            got_first_piece = true;
        }
    }
    ASSERT_TRUE(got_first_piece);

    // Queue a burst of requests, then advance past MinChokePeriodSec and choke synchronously.
    for (uint32_t piece = 1U; piece <= 16U; ++piece)
    {
        ASSERT_TRUE(sendRequest(peer_sock, piece, 0U, BlockSize));
    }

    // Give session_thread_ a brief moment to ingest the requests and dispatch async reads.
    std::this_thread::sleep_for(5ms);

    runSync(
        [&]()
        {
            auto const saved = tr_time();
            tr_timeUpdate(saved + 15);
            msgs->set_choke(true);
            tr_timeUpdate(saved);
        });

    auto saw_choke = false;
    auto pieces_after_choke = 0;
    auto const choke_deadline = std::chrono::steady_clock::now() + 1500ms;
    while (!saw_choke && std::chrono::steady_clock::now() < choke_deadline)
    {
        auto const frame = recvFrame(peer_sock, 150ms);
        if (!frame)
        {
            continue;
        }
        if (frame->id == 0U)
        {
            saw_choke = true;
        }
    }
    ASSERT_TRUE(saw_choke);

    auto const post_choke_deadline = std::chrono::steady_clock::now() + 250ms;
    while (std::chrono::steady_clock::now() < post_choke_deadline)
    {
        auto const frame = recvFrame(peer_sock, 50ms);
        if (!frame)
        {
            continue;
        }
        if (frame->id == 7U)
        {
            ++pieces_after_choke;
        }
    }
    EXPECT_EQ(0, pieces_after_choke);

    runSync([&]() { msgs.reset(); });
    tr_net_close_socket(peer_sock);
}

TEST_F(PeerMsgsTest, PipelinedEncryptedHandshakePreservesRc4Stream)
{
    auto const info_hash = tr_sha1::digest("mse-pipelined-test"sv);
    auto const peer_id = tr_peerIdInit();
    auto mediator = HandshakeMediatorMock{ session_ };
    mediator.torrents.emplace(
        info_hash,
        tr_handshake::Mediator::TorrentInfo{
            .info_hash = info_hash,
            .client_peer_id = tr_peerIdInit(),
            .id = tr_torrent_id_t{ 42 },
            .is_done = false,
            .is_running = true,
        });

    auto socks = makeSocketPair();
    auto io = std::shared_ptr<tr_peerIo>{};
    auto res_mu = std::mutex{};
    auto res = std::optional<tr_handshake::Result>{};
    auto handshake = std::optional<tr_handshake>{};

    runSync(
        [&]()
        {
            auto peer_sock = tr_peer_socket_tcp::create(*session_, peer_addr_, static_cast<tr_socket_t>(socks[0]));
            io = tr_peerIo::new_incoming(session_, &session_->top_bandwidth_, std::move(peer_sock));
            handshake.emplace(
                &mediator,
                io,
                TR_ENCRYPTION_REQUIRED,
                [&](tr_handshake::Result const& r)
                {
                    auto const lock = std::scoped_lock{ res_mu };
                    res = r;
                    return true;
                });
        });

    using MseDh = tr_message_stream_encryption::DH;
    auto dh = MseDh{ MseDh::randomPrivateKey() };
    auto const ya = dh.publicKey();
    ASSERT_TRUE(sendAll(socks[1], std::data(ya), std::size(ya)));

    auto yb = MseDh::key_bigend_t{};
    ASSERT_TRUE(recvExact(socks[1], std::data(yb), std::size(yb), 3s));
    dh.setPeerPublicKey(yb);

    auto filter = tr_message_stream_encryption::Filter{};
    filter.encrypt_init(false, dh, info_hash);
    filter.decrypt_init(false, dh, info_hash);

    // Build BITFIELD (1 byte) + UNCHOKE pipelined directly behind the 68-byte BT handshake.
    auto pipelined = std::vector<uint8_t>{
        0, 0, 0, 2, 5, 0x80, // BITFIELD: 1 byte, piece 0 set
        0, 0, 0, 1, 1,       // UNCHOKE
    };

    auto bt_hs = std::array<uint8_t, tr_handshake::HandshakeSize>{};
    std::memcpy(std::data(bt_hs), std::data(tr_handshake::HandshakeName), std::size(tr_handshake::HandshakeName));
    std::memcpy(std::data(bt_hs) + 28, std::data(info_hash), std::size(info_hash));
    std::memcpy(std::data(bt_hs) + 48, std::data(peer_id), std::size(peer_id));

    auto plain_tail = std::vector<uint8_t>{};
    plain_tail.insert(std::end(plain_tail), 8U, 0U); // VC
    auto crypto_provide = std::array<uint8_t, 4>{};
    write_be32(std::data(crypto_provide), tr_handshake::CryptoProvideRC4);
    plain_tail.insert(std::end(plain_tail), std::begin(crypto_provide), std::end(crypto_provide));
    auto pad_c_len = std::array<uint8_t, 2>{ 0, 0 };
    plain_tail.insert(std::end(plain_tail), std::begin(pad_c_len), std::end(pad_c_len));
    auto ia_len = std::array<uint8_t, 2>{};
    write_be16(std::data(ia_len), static_cast<uint16_t>(std::size(bt_hs)));
    plain_tail.insert(std::end(plain_tail), std::begin(ia_len), std::end(ia_len));
    plain_tail.insert(std::end(plain_tail), std::begin(bt_hs), std::end(bt_hs));
    plain_tail.insert(std::end(plain_tail), std::begin(pipelined), std::end(pipelined));

    auto enc_tail = std::vector<uint8_t>(std::size(plain_tail));
    filter.encrypt(std::data(plain_tail), std::size(plain_tail), std::data(enc_tail));

    auto const req1 = tr_sha1::digest("req1"sv, dh.secret());
    auto const req2 = tr_sha1::digest("req2"sv, info_hash);
    auto const req3 = tr_sha1::digest("req3"sv, dh.secret());
    auto xored = tr_sha1_digest_t{};
    for (size_t i = 0; i < std::size(xored); ++i)
    {
        xored[i] = req2[i] ^ req3[i];
    }

    auto out = std::vector<uint8_t>{};
    auto const append_bytes = [&](auto const& arr)
    {
        auto const* p = reinterpret_cast<uint8_t const*>(std::data(arr));
        out.insert(std::end(out), p, p + std::size(arr));
    };
    append_bytes(req1);
    append_bytes(xored);
    out.insert(std::end(out), std::begin(enc_tail), std::end(enc_tail));
    ASSERT_TRUE(sendAll(socks[1], std::data(out), std::size(out)));

    ASSERT_TRUE(waitFor(
        [&]()
        {
            auto const lock = std::scoped_lock{ res_mu };
            return res.has_value();
        },
        MaxWait));

    {
        auto const lock = std::scoped_lock{ res_mu };
        ASSERT_TRUE(res->is_connected);
        EXPECT_TRUE(res->read_anything_from_peer);
        EXPECT_TRUE(io->is_encrypted());
        ASSERT_TRUE(res->peer_id.has_value());
        EXPECT_EQ(peer_id, *res->peer_id);
    }

    // Drain any remaining pipelined bytes from tr_peerIo and confirm exact RC4 alignment.
    ASSERT_TRUE(waitFor(
        [&]()
        {
            auto ready = false;
            runSync([&]() { ready = io->read_buffer_size() >= std::size(pipelined); });
            return ready;
        },
        MaxWait));

    auto got = std::vector<uint8_t>(std::size(pipelined));
    runSync([&]() { io->read_bytes(std::data(got), std::size(got)); });
    EXPECT_EQ(pipelined, got);

    runSync(
        [&]()
        {
            handshake.reset();
            io.reset();
        });
    tr_net_close_socket(socks[1]);
}

TEST_F(PeerMsgsTest, VerifiedDownloadSkipsSecondHashOnFirstUpload)
{
    auto* const tor = zeroTorrentInit(ZeroTorrentState::NoFiles);
    ASSERT_NE(nullptr, tor);
    auto const tor_id = tor->id();

    auto mu = std::mutex{};
    auto cv = std::condition_variable{};
    auto piece0_done = false;
    auto conn = tor->piece_completed_.connect(
        [&](tr_torrent* /*t*/, tr_piece_index_t piece)
        {
            if (piece == 0U)
            {
                auto const lock = std::scoped_lock{ mu };
                piece0_done = true;
                cv.notify_all();
            }
        });

    auto* const sess = session_;
    runSync(
        [sess, tor_id]()
        {
            auto* const t = sess->torrents().get(tor_id);
            ASSERT_NE(nullptr, t);
            auto const span = t->block_span_for_piece(0U);
            for (auto block = span.begin; block < span.end; ++block)
            {
                auto const byte_span = t->block_info().byte_span_for_block(block);
                auto const len = static_cast<size_t>(byte_span.end - byte_span.begin);
                auto data = std::make_unique<tr::LocalData::BlockData>(len, uint8_t{ 0U });
                sess->local_data.write(
                    tor_id,
                    byte_span,
                    std::move(data),
                    [sess, block](tr_torrent_id_t id, tr_byte_span_t /*span*/, tr_error const& error)
                    {
                        EXPECT_FALSE(error) << error;
                        if (auto* const target = sess->torrents().get(id); target != nullptr)
                        {
                            target->on_block_received(block);
                        }
                    });
            }
        });

    {
        auto lock = std::unique_lock{ mu };
        ASSERT_TRUE(cv.wait_for(lock, MaxWait, [&]() { return piece0_done; }));
    }

    auto has_piece = false;
    auto is_checked = false;
    runSync(
        [&]()
        {
            has_piece = tor->has_piece(0U);
            is_checked = tor->is_piece_checked(0U);
        });
    EXPECT_TRUE(has_piece);
    EXPECT_TRUE(is_checked);

    auto [msgs, peer_sock] = attachPeer(tor);
    ASSERT_NE(nullptr, msgs);

    runSync(
        [&]()
        {
            msgs->set_choke(false);
            msgs->pulse();
        });

    ASSERT_TRUE(sendInterested(peer_sock));
    ASSERT_TRUE(sendRequest(peer_sock, 0U, 0U, BlockSize));

    auto got_piece = false;
    auto const deadline = std::chrono::steady_clock::now() + 3s;
    while (!got_piece && std::chrono::steady_clock::now() < deadline)
    {
        runSync([&]() { msgs->pulse(); });
        auto const frame = recvFrame(peer_sock, 150ms);
        if (!frame)
        {
            continue;
        }
        if (frame->id == 7U)
        {
            ASSERT_EQ(8U + BlockSize, std::size(frame->payload));
            EXPECT_EQ(0U, read_be32(std::data(frame->payload)));
            EXPECT_EQ(0U, read_be32(std::data(frame->payload) + 4));
            EXPECT_TRUE(std::all_of(
                std::begin(frame->payload) + 8,
                std::end(frame->payload),
                [](uint8_t b) { return b == 0U; }));
            got_piece = true;
        }
    }
    EXPECT_TRUE(got_piece);

    runSync([&]() { is_checked = tor->is_piece_checked(0U); });
    EXPECT_TRUE(is_checked);

    conn.disconnect();
    runSync([&]() { msgs.reset(); });
    tr_net_close_socket(peer_sock);
}

} // namespace tr::test
