// This file Copyright (C) 2026 Mnemosyne LLC.
// It may be used under GPLv2 (SPDX: GPL-2.0-only), GPLv3 (SPDX: GPL-3.0-only),
// or any future license endorsed by Mnemosyne LLC.
// License text can be found in the licenses/ folder.

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <future>
#include <mutex>
#include <optional>
#include <set>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <libtransmission/crypto-utils.h>
#include <libtransmission/error.h>
#include <libtransmission/local-data.h>

using namespace std::literals;

namespace
{

class StubBackend final : public tr::LocalData::Backend
{
public:
    [[nodiscard]] tr_error_code_t read(
        [[maybe_unused]] tr_torrent_id_t tor_id,
        tr_byte_span_t byte_span,
        tr::LocalData::BlockData& setme) override
    {
        read_span = byte_span;
        setme.assign({ uint8_t{ 1U }, uint8_t{ 2U }, uint8_t{ 3U } });
        return read_err;
    }

    [[nodiscard]] tr_error_code_t test_piece(
        [[maybe_unused]] tr_torrent_id_t tor_id,
        tr_piece_index_t piece,
        tr_sha1_digest_t& setme_hash) override
    {
        tested_piece = piece;
        setme_hash = hash;
        return test_err;
    }

    [[nodiscard]] tr_error_code_t write(
        [[maybe_unused]] tr_torrent_id_t tor_id,
        tr_byte_span_t byte_span,
        tr::LocalData::BlockData const& data) override
    {
        write_span = byte_span;
        last_write.assign(std::begin(data), std::end(data));
        return write_err;
    }

    [[nodiscard]] tr_error_code_t move(
        [[maybe_unused]] tr_torrent_id_t id,
        std::string_view old_parent,
        std::string_view parent,
        std::string_view parent_name) override
    {
        moved_from = std::string{ old_parent };
        moved_to = std::string{ parent };
        moved_name = std::string{ parent_name };
        return move_err;
    }

    [[nodiscard]] tr_error_code_t remove(
        [[maybe_unused]] tr_torrent_id_t id,
        [[maybe_unused]] tr_torrent_remove_func remove_func) override
    {
        remove_called = true;
        return remove_err;
    }

    void rename(tr_torrent_id_t id, std::string_view oldpath, std::string_view newname, tr_torrent_rename_done_func callback)
        override
    {
        renamed_from = std::string{ oldpath };
        renamed_to = std::string{ newname };
        if (callback != nullptr)
        {
            callback(id, oldpath, newname, tr_error{});
        }
    }

    void close_all() override
    {
        close_all_called = true;
    }

    void close_torrent(tr_torrent_id_t tor_id) override
    {
        closed_torrent = tor_id;
    }

    void close_file(tr_torrent_id_t tor_id, tr_file_index_t file_num) override
    {
        closed_file = std::pair{ tor_id, file_num };
    }

    tr_error_code_t read_err = 0;
    tr_error_code_t test_err = 0;
    tr_error_code_t write_err = 0;
    tr_error_code_t move_err = 0;
    tr_error_code_t remove_err = 0;
    bool remove_called = false;
    bool close_all_called = false;
    tr_byte_span_t read_span{};
    tr_byte_span_t write_span{};
    tr_piece_index_t tested_piece = 0;
    tr_sha1_digest_t hash = tr_sha1::digest("local-data-test"sv);
    std::vector<uint8_t> last_write;
    std::string moved_from;
    std::string moved_to;
    std::string moved_name;
    std::string renamed_from;
    std::string renamed_to;
    tr_torrent_id_t closed_torrent = -1;
    std::optional<std::pair<tr_torrent_id_t, tr_file_index_t>> closed_file;
};

} // namespace

TEST(LocalData, ReadRunsInline)
{
    auto backend = std::make_unique<StubBackend>();
    auto* raw_backend = backend.get();
    auto local_data = tr::LocalData{ std::move(backend) };

    auto called = false;
    local_data.read(
        7,
        { .begin = 10U, .end = 13U },
        [&called, raw_backend](tr_torrent_id_t tor_id, tr_byte_span_t byte_span, tr_error const& error, auto data)
        {
            called = true;
            EXPECT_EQ(7, tor_id);
            EXPECT_EQ(raw_backend->read_span.begin, byte_span.begin);
            EXPECT_EQ(raw_backend->read_span.end, byte_span.end);
            EXPECT_FALSE(error);
            ASSERT_NE(nullptr, data);
            EXPECT_EQ((std::vector<uint8_t>{ 1U, 2U, 3U }), std::vector<uint8_t>(std::begin(*data), std::end(*data)));
        });

    EXPECT_TRUE(called);
}

TEST(LocalData, TestPieceRunsInline)
{
    auto backend = std::make_unique<StubBackend>();
    auto* raw_backend = backend.get();
    auto local_data = tr::LocalData{ std::move(backend) };

    auto called = false;
    local_data.test_piece(
        9,
        3,
        [&called, raw_backend](tr_torrent_id_t tor_id, tr_piece_index_t piece, tr_error const& error, auto hash)
        {
            called = true;
            EXPECT_EQ(9, tor_id);
            EXPECT_EQ(raw_backend->tested_piece, piece);
            EXPECT_FALSE(error);
            ASSERT_TRUE(hash.has_value());
            EXPECT_EQ(raw_backend->hash, *hash);
        });

    EXPECT_TRUE(called);
}

TEST(LocalData, WriteRunsInline)
{
    auto backend = std::make_unique<StubBackend>();
    auto* raw_backend = backend.get();
    auto local_data = tr::LocalData{ std::move(backend) };

    auto data = std::make_unique<tr::LocalData::BlockData>();
    data->assign({ uint8_t{ 4U }, uint8_t{ 5U }, uint8_t{ 6U } });

    auto called = false;
    local_data.write(
        11,
        { .begin = 20U, .end = 23U },
        std::move(data),
        [&called, raw_backend](tr_torrent_id_t tor_id, tr_byte_span_t byte_span, tr_error const& error)
        {
            called = true;
            EXPECT_EQ(11, tor_id);
            EXPECT_EQ(raw_backend->write_span.begin, byte_span.begin);
            EXPECT_EQ(raw_backend->write_span.end, byte_span.end);
            EXPECT_FALSE(error);
            EXPECT_EQ((std::vector<uint8_t>{ 4U, 5U, 6U }), raw_backend->last_write);
        });

    EXPECT_TRUE(called);
    EXPECT_EQ(0U, local_data.enqueued_write_bytes());
}

TEST(LocalData, AdminOperationsDelegate)
{
    auto backend = std::make_unique<StubBackend>();
    auto* raw_backend = backend.get();
    auto local_data = tr::LocalData{ std::move(backend) };

    auto move_called = false;
    local_data.move(
        5,
        "/old",
        "/new",
        "name",
        [&move_called](tr_torrent_id_t tor_id, tr_error const& error)
        {
            move_called = true;
            EXPECT_EQ(5, tor_id);
            EXPECT_FALSE(error);
        });
    EXPECT_TRUE(move_called);
    EXPECT_EQ("/old", raw_backend->moved_from);
    EXPECT_EQ("/new", raw_backend->moved_to);
    EXPECT_EQ("name", raw_backend->moved_name);

    auto rename_called = false;
    local_data.rename(
        8,
        "old",
        "new",
        [&rename_called](tr_torrent_id_t tor_id, std::string_view oldpath, std::string_view newname, tr_error const& error)
        {
            rename_called = true;
            EXPECT_EQ(8, tor_id);
            EXPECT_EQ("old", oldpath);
            EXPECT_EQ("new", newname);
            EXPECT_FALSE(error);
        });
    EXPECT_TRUE(rename_called);

    local_data.remove(12, {});
    EXPECT_TRUE(raw_backend->remove_called);

    local_data.close_file(13, 2);
    ASSERT_TRUE(raw_backend->closed_file.has_value());
    EXPECT_EQ(13, raw_backend->closed_file->first);
    EXPECT_EQ(2, raw_backend->closed_file->second);

    local_data.close_torrent(14);
    EXPECT_EQ(14, raw_backend->closed_torrent);

    local_data.close_all();
    EXPECT_TRUE(raw_backend->close_all_called);

    local_data.shutdown();
}

namespace
{

class AsyncStubBackend final : public tr::LocalData::Backend
{
public:
    static constexpr uint64_t PieceSize = 64U;

    std::function<void(tr_torrent_id_t, tr_byte_span_t)> on_write;
    std::function<void(tr_torrent_id_t, tr_byte_span_t)> on_read;
    std::function<void(tr_torrent_id_t, tr_piece_index_t)> on_test_piece;
    std::function<tr_error_code_t(tr_torrent_id_t, std::string_view, std::string_view, std::string_view, std::atomic<bool> const*)>
        on_move;
    std::function<void(tr_torrent_id_t)> on_close_torrent;

    [[nodiscard]] tr_byte_span_t piece_byte_span([[maybe_unused]] tr_torrent_id_t tor_id, tr_piece_index_t piece)
        const override
    {
        auto const begin = uint64_t{ piece } * PieceSize;
        return { .begin = begin, .end = begin + PieceSize };
    }

    [[nodiscard]] tr_error_code_t read(
        tr_torrent_id_t tor_id,
        tr_byte_span_t byte_span,
        tr::LocalData::BlockData& setme) override
    {
        if (on_read)
        {
            on_read(tor_id, byte_span);
        }

        auto const lock = std::scoped_lock{ mutex_ };
        auto const len = static_cast<size_t>(byte_span.end - byte_span.begin);
        setme.resize(len);
        for (size_t i = 0; i < len; ++i)
        {
            auto const pos = static_cast<size_t>(byte_span.begin) + i;
            setme[i] = pos < std::size(storage_) ? storage_[pos] : uint8_t{ 0U };
        }
        return 0;
    }

    [[nodiscard]] tr_error_code_t test_piece(
        tr_torrent_id_t tor_id,
        tr_piece_index_t piece,
        tr_sha1_digest_t& setme_hash) override
    {
        if (on_test_piece)
        {
            on_test_piece(tor_id, piece);
        }

        auto const span = piece_byte_span(tor_id, piece);
        auto sha = tr_sha1{};
        auto const lock = std::scoped_lock{ mutex_ };
        auto buf = std::vector<uint8_t>(static_cast<size_t>(span.end - span.begin), 0U);
        for (size_t i = 0; i < std::size(buf); ++i)
        {
            auto const pos = static_cast<size_t>(span.begin) + i;
            if (pos < std::size(storage_))
            {
                buf[i] = storage_[pos];
            }
        }
        sha.add(std::data(buf), std::size(buf));
        setme_hash = sha.finish();
        return 0;
    }

    [[nodiscard]] tr_error_code_t write(
        tr_torrent_id_t tor_id,
        tr_byte_span_t byte_span,
        tr::LocalData::BlockData const& data) override
    {
        if (on_write)
        {
            on_write(tor_id, byte_span);
        }

        auto const lock = std::scoped_lock{ mutex_ };
        auto const end = static_cast<size_t>(byte_span.end);
        if (end > std::size(storage_))
        {
            storage_.resize(end, 0U);
        }
        std::copy(std::begin(data), std::end(data), std::begin(storage_) + static_cast<ptrdiff_t>(byte_span.begin));
        return 0;
    }

    [[nodiscard]] tr_error_code_t move(
        tr_torrent_id_t id,
        std::string_view old_parent,
        std::string_view parent,
        std::string_view parent_name) override
    {
        return move(id, old_parent, parent, parent_name, nullptr);
    }

    [[nodiscard]] tr_error_code_t move(
        tr_torrent_id_t id,
        std::string_view old_parent,
        std::string_view parent,
        std::string_view parent_name,
        std::atomic<bool> const* cancel) override
    {
        if (on_move)
        {
            return on_move(id, old_parent, parent, parent_name, cancel);
        }

        return 0;
    }

    [[nodiscard]] tr_error_code_t remove(
        [[maybe_unused]] tr_torrent_id_t id,
        [[maybe_unused]] tr_torrent_remove_func remove_func) override
    {
        return 0;
    }

    void rename(
        [[maybe_unused]] tr_torrent_id_t id,
        [[maybe_unused]] std::string_view oldpath,
        [[maybe_unused]] std::string_view newname,
        [[maybe_unused]] tr_torrent_rename_done_func callback) override
    {
    }

    void close_all() override
    {
    }

    void close_torrent(tr_torrent_id_t tor_id) override
    {
        if (on_close_torrent)
        {
            on_close_torrent(tor_id);
        }
    }

    void close_file([[maybe_unused]] tr_torrent_id_t tor_id, [[maybe_unused]] tr_file_index_t file_num) override
    {
    }

private:
    std::mutex mutex_;
    std::vector<uint8_t> storage_;
};

} // namespace

TEST(LocalData, AsyncWriteThenTestPieceOrdering)
{
    auto backend = std::make_unique<AsyncStubBackend>();
    auto writes_done = std::atomic<int>{ 0 };
    auto writes_seen_by_test = std::atomic<int>{ -1 };

    backend->on_write = [&writes_done](tr_torrent_id_t /*tor_id*/, tr_byte_span_t /*byte_span*/)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds{ 15 });
        writes_done.fetch_add(1);
    };
    backend->on_test_piece = [&writes_done, &writes_seen_by_test](tr_torrent_id_t /*tor_id*/, tr_piece_index_t /*piece*/)
    {
        writes_seen_by_test.store(writes_done.load());
    };

    auto local_data = tr::LocalData{ std::move(backend), 4U };

    auto expected_piece = std::vector<uint8_t>(AsyncStubBackend::PieceSize);
    for (size_t i = 0; i < std::size(expected_piece); ++i)
    {
        expected_piece[i] = static_cast<uint8_t>((i * 7U + 3U) & 0xFFU);
    }
    auto const expected_hash = tr_sha1::digest(std::string_view{
        reinterpret_cast<char const*>(std::data(expected_piece)),
        std::size(expected_piece) });

    auto chunk1 = std::make_unique<tr::LocalData::BlockData>();
    chunk1->assign(std::begin(expected_piece), std::begin(expected_piece) + 32);
    auto chunk2 = std::make_unique<tr::LocalData::BlockData>();
    chunk2->assign(std::begin(expected_piece) + 32, std::end(expected_piece));

    auto test_called = std::atomic<bool>{ false };
    auto got_hash = std::optional<tr_sha1_digest_t>{};

    local_data.write(1, { .begin = 0U, .end = 32U }, std::move(chunk1), {});
    local_data.write(1, { .begin = 32U, .end = 64U }, std::move(chunk2), {});
    local_data.test_piece(
        1,
        0,
        [&test_called, &got_hash](
            tr_torrent_id_t tor_id,
            tr_piece_index_t piece,
            tr_error const& error,
            std::optional<tr_sha1_digest_t> hash)
        {
            EXPECT_EQ(1, tor_id);
            EXPECT_EQ(0U, piece);
            EXPECT_FALSE(error);
            got_hash = hash;
            test_called.store(true);
        });

    local_data.shutdown();

    EXPECT_TRUE(test_called.load());
    EXPECT_EQ(2, writes_seen_by_test.load());
    ASSERT_TRUE(got_hash.has_value());
    EXPECT_EQ(expected_hash, *got_hash);
}

TEST(LocalData, AsyncWorkRunsInParallelAcrossWorkers)
{
    auto backend = std::make_unique<AsyncStubBackend>();
    auto mutex = std::mutex{};
    auto cv = std::condition_variable{};
    auto active = 0;
    auto max_active = 0;
    auto reached = 0;
    auto threads = std::set<std::thread::id>{};

    backend->on_read = [&](tr_torrent_id_t /*tor_id*/, tr_byte_span_t /*byte_span*/)
    {
        auto lock = std::unique_lock{ mutex };
        threads.insert(std::this_thread::get_id());
        ++active;
        ++reached;
        max_active = std::max(max_active, active);
        cv.notify_all();
        cv.wait_for(lock, std::chrono::milliseconds{ 500 }, [&]() { return reached >= 2; });
        --active;
    };

    auto local_data = tr::LocalData{ std::move(backend), 4U };
    auto reads_done = std::atomic<int>{ 0 };

    for (uint64_t i = 0; i < 4U; ++i)
    {
        auto const begin = i * AsyncStubBackend::PieceSize;
        local_data.read(
            1,
            { .begin = begin, .end = begin + 4U },
            [&reads_done](tr_torrent_id_t, tr_byte_span_t, tr_error const& error, auto)
            {
                EXPECT_FALSE(error);
                reads_done.fetch_add(1);
            });
    }

    local_data.shutdown();

    EXPECT_EQ(4, reads_done.load());
    EXPECT_GE(max_active, 2);
    EXPECT_GE(std::size(threads), 2U);
}

TEST(LocalData, EnqueuedWriteBytesTracksInFlightWrites)
{
    auto backend = std::make_unique<AsyncStubBackend>();
    auto mutex = std::mutex{};
    auto cv = std::condition_variable{};
    auto entered = false;
    auto release = false;

    backend->on_write = [&](tr_torrent_id_t /*tor_id*/, tr_byte_span_t /*byte_span*/)
    {
        auto lock = std::unique_lock{ mutex };
        entered = true;
        cv.notify_all();
        cv.wait(lock, [&]() { return release; });
    };

    auto const baseline = tr::LocalData::enqueued_write_bytes();
    auto local_data = tr::LocalData{ std::move(backend), 2U };

    static constexpr size_t WriteLen = 1024U;
    auto data = std::make_unique<tr::LocalData::BlockData>(WriteLen, uint8_t{ 0x5AU });
    local_data.write(1, { .begin = 0U, .end = WriteLen }, std::move(data), {});

    {
        auto lock = std::unique_lock{ mutex };
        ASSERT_TRUE(cv.wait_for(lock, std::chrono::seconds{ 5 }, [&]() { return entered; }));
        EXPECT_EQ(WriteLen, local_data.pending_write_bytes());
        EXPECT_GE(tr::LocalData::enqueued_write_bytes(), baseline + WriteLen);
        release = true;
    }
    cv.notify_all();

    local_data.shutdown();

    EXPECT_EQ(0U, local_data.pending_write_bytes());
    EXPECT_EQ(baseline, tr::LocalData::enqueued_write_bytes());
}

TEST(LocalData, CloseTorrentAndShutdownDrainInFlightOps)
{
    auto backend = std::make_unique<AsyncStubBackend>();
    auto writes_done = std::atomic<int>{ 0 };
    auto writes_at_close = std::atomic<int>{ -1 };

    backend->on_write = [&writes_done](tr_torrent_id_t /*tor_id*/, tr_byte_span_t /*byte_span*/)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds{ 20 });
        writes_done.fetch_add(1);
    };
    backend->on_close_torrent = [&writes_done, &writes_at_close](tr_torrent_id_t tor_id)
    {
        EXPECT_EQ(5, tor_id);
        writes_at_close.store(writes_done.load());
    };

    auto local_data = tr::LocalData{ std::move(backend), 4U };

    auto c1 = std::make_unique<tr::LocalData::BlockData>(16U, uint8_t{ 1U });
    auto c2 = std::make_unique<tr::LocalData::BlockData>(16U, uint8_t{ 2U });
    local_data.write(5, { .begin = 0U, .end = 16U }, std::move(c1), {});
    local_data.write(5, { .begin = 64U, .end = 80U }, std::move(c2), {});
    local_data.close_torrent(5);

    EXPECT_EQ(2, writes_at_close.load());

    auto completions = std::atomic<int>{ 0 };
    auto c3 = std::make_unique<tr::LocalData::BlockData>(16U, uint8_t{ 3U });
    auto c4 = std::make_unique<tr::LocalData::BlockData>(16U, uint8_t{ 4U });
    local_data.write(
        5,
        { .begin = 0U, .end = 16U },
        std::move(c3),
        [&completions](tr_torrent_id_t, tr_byte_span_t, tr_error const& error)
        {
            EXPECT_FALSE(error);
            completions.fetch_add(1);
        });
    local_data.write(
        5,
        { .begin = 64U, .end = 80U },
        std::move(c4),
        [&completions](tr_torrent_id_t, tr_byte_span_t, tr_error const& error)
        {
            EXPECT_FALSE(error);
            completions.fetch_add(1);
        });

    local_data.shutdown();
    EXPECT_EQ(2, completions.load());
}

TEST(LocalData, PostCallbackDispatchesCompletions)
{
    auto mutex = std::mutex{};
    auto cv = std::condition_variable{};
    auto posted = std::deque<std::function<void()>>{};

    auto post_cb = [&](std::function<void()> fn)
    {
        {
            auto const lock = std::scoped_lock{ mutex };
            posted.push_back(std::move(fn));
        }
        cv.notify_all();
    };

    auto backend = std::make_unique<AsyncStubBackend>();
    auto local_data = tr::LocalData{ std::move(backend), 2U, post_cb };

    auto const main_tid = std::this_thread::get_id();
    auto read_done = std::atomic<bool>{ false };
    auto write_done = std::atomic<bool>{ false };
    auto read_tid = std::thread::id{};
    auto write_tid = std::thread::id{};

    auto data = std::make_unique<tr::LocalData::BlockData>(8U, uint8_t{ 0xABU });
    local_data.write(
        1,
        { .begin = 0U, .end = 8U },
        std::move(data),
        [&](tr_torrent_id_t, tr_byte_span_t, tr_error const& error)
        {
            EXPECT_FALSE(error);
            write_tid = std::this_thread::get_id();
            write_done.store(true);
        });
    local_data.read(
        1,
        { .begin = 64U, .end = 72U },
        [&](tr_torrent_id_t, tr_byte_span_t, tr_error const& error, auto)
        {
            EXPECT_FALSE(error);
            read_tid = std::this_thread::get_id();
            read_done.store(true);
        });

    {
        auto lock = std::unique_lock{ mutex };
        ASSERT_TRUE(cv.wait_for(lock, std::chrono::seconds{ 5 }, [&]() { return std::size(posted) >= 2U; }));
    }

    EXPECT_FALSE(read_done.load());
    EXPECT_FALSE(write_done.load());

    while (true)
    {
        auto fn = std::function<void()>{};
        {
            auto const lock = std::scoped_lock{ mutex };
            if (std::empty(posted))
            {
                break;
            }
            fn = std::move(posted.front());
            posted.pop_front();
        }
        fn();
    }

    EXPECT_TRUE(read_done.load());
    EXPECT_TRUE(write_done.load());
    EXPECT_EQ(main_tid, read_tid);
    EXPECT_EQ(main_tid, write_tid);

    local_data.shutdown();
}

TEST(LocalData, WriteQueueBackpressureThresholds)
{
    auto backend = std::make_unique<AsyncStubBackend>();
    auto mutex = std::mutex{};
    auto cv = std::condition_variable{};
    auto entered = false;
    auto release = false;

    backend->on_write = [&](tr_torrent_id_t /*tor_id*/, tr_byte_span_t /*byte_span*/)
    {
        auto lock = std::unique_lock{ mutex };
        if (!entered)
        {
            entered = true;
            cv.notify_all();
        }
        cv.wait(lock, [&]() { return release; });
    };

    auto const baseline = tr::LocalData::enqueued_write_bytes();
    auto local_data = tr::LocalData{ std::move(backend), 2U };

    static constexpr size_t ChunkSize = 16U * 1024U;
    static constexpr uint64_t SoftChunks = tr::LocalData::WriteQueueSoftLimitBytes / ChunkSize;
    static constexpr uint64_t HardChunks = tr::LocalData::WriteQueueHardLimitBytes / ChunkSize;

    auto offset = uint64_t{ 0U };
    auto enqueue_chunk = [&]()
    {
        auto data = std::make_unique<tr::LocalData::BlockData>(ChunkSize, uint8_t{ 0x11U });
        local_data.write(1, { .begin = offset, .end = offset + ChunkSize }, std::move(data), {});
        offset += ChunkSize;
    };

    enqueue_chunk();
    {
        auto lock = std::unique_lock{ mutex };
        ASSERT_TRUE(cv.wait_for(lock, std::chrono::seconds{ 5 }, [&]() { return entered; }));
    }

    for (uint64_t i = 1U; i < SoftChunks; ++i)
    {
        enqueue_chunk();
    }
    EXPECT_EQ(tr::LocalData::WriteQueueSoftLimitBytes, local_data.pending_write_bytes());
    EXPECT_GE(tr::LocalData::enqueued_write_bytes(), baseline + tr::LocalData::WriteQueueSoftLimitBytes);

    for (uint64_t i = SoftChunks; i < HardChunks; ++i)
    {
        enqueue_chunk();
    }
    EXPECT_EQ(tr::LocalData::WriteQueueHardLimitBytes, local_data.pending_write_bytes());
    EXPECT_GE(tr::LocalData::enqueued_write_bytes(), baseline + tr::LocalData::WriteQueueHardLimitBytes);

    {
        auto const lock = std::scoped_lock{ mutex };
        release = true;
    }
    cv.notify_all();

    local_data.shutdown();

    EXPECT_EQ(0U, local_data.pending_write_bytes());
    EXPECT_EQ(baseline, tr::LocalData::enqueued_write_bytes());
}

TEST(LocalData, IdleWorkersDoNotWakeOnEmptyQueue)
{
    auto mutex = std::mutex{};
    auto cv = std::condition_variable{};
    auto posted = std::deque<std::function<void()>>{};

    auto post_cb = [&](std::function<void()> fn)
    {
        {
            auto const lock = std::scoped_lock{ mutex };
            posted.push_back(std::move(fn));
        }
        cv.notify_one();
    };

    auto backend = std::make_unique<AsyncStubBackend>();
    auto local_data = tr::LocalData{ std::move(backend), 4U, post_cb };

    // Give workers time to park on worker_cv_.
    std::this_thread::sleep_for(std::chrono::milliseconds{ 20 });

    auto done = false;

    for (uint64_t i = 0; i < 200U; ++i)
    {
        done = false;
        auto data = std::make_unique<tr::LocalData::BlockData>(16U, static_cast<uint8_t>(i & 0xFFU));
        auto const begin = (i % 8U) * AsyncStubBackend::PieceSize;
        local_data.write(
            1,
            { .begin = begin, .end = begin + 16U },
            std::move(data),
            [&](tr_torrent_id_t, tr_byte_span_t, tr_error const& error)
            {
                EXPECT_FALSE(error);
                done = true;
            });

        auto fn = std::function<void()>{};
        {
            auto lock = std::unique_lock{ mutex };
            ASSERT_TRUE(cv.wait_for(lock, std::chrono::seconds{ 5 }, [&]() { return !std::empty(posted); }));
            fn = std::move(posted.front());
            posted.pop_front();
        }
        fn();
        ASSERT_TRUE(done);
    }

    EXPECT_LE(local_data.empty_worker_wakeups(), 10U);
    local_data.shutdown();
}

TEST(LocalData, UnblockingWriteWakesMultipleConflictingReaders)
{
    auto backend = std::make_unique<AsyncStubBackend>();
    auto mutex = std::mutex{};
    auto cv = std::condition_variable{};
    auto write_entered = false;
    auto release_write = false;
    auto active_readers = 0;
    auto max_active_readers = 0;
    auto readers_reached = 0;

    backend->on_write = [&](tr_torrent_id_t /*tor_id*/, tr_byte_span_t /*byte_span*/)
    {
        auto lock = std::unique_lock{ mutex };
        write_entered = true;
        cv.notify_all();
        cv.wait(lock, [&]() { return release_write; });
    };

    backend->on_read = [&](tr_torrent_id_t /*tor_id*/, tr_byte_span_t /*byte_span*/)
    {
        auto lock = std::unique_lock{ mutex };
        ++active_readers;
        ++readers_reached;
        max_active_readers = std::max(max_active_readers, active_readers);
        cv.notify_all();
        cv.wait_for(lock, std::chrono::seconds{ 2 }, [&]() { return readers_reached >= 2; });
        --active_readers;
    };

    auto local_data = tr::LocalData{ std::move(backend), 4U };
    auto write_data = std::make_unique<tr::LocalData::BlockData>(AsyncStubBackend::PieceSize, uint8_t{ 0x22U });
    local_data.write(1, { .begin = 0U, .end = AsyncStubBackend::PieceSize }, std::move(write_data), {});

    {
        auto lock = std::unique_lock{ mutex };
        ASSERT_TRUE(cv.wait_for(lock, std::chrono::seconds{ 5 }, [&]() { return write_entered; }));
    }

    auto reads_done = std::atomic<int>{ 0 };
    for (int i = 0; i < 3; ++i)
    {
        local_data.read(
            1,
            { .begin = 0U, .end = AsyncStubBackend::PieceSize },
            [&reads_done](tr_torrent_id_t, tr_byte_span_t, tr_error const& error, auto)
            {
                EXPECT_FALSE(error);
                reads_done.fetch_add(1);
            });
    }

    // Give idle workers time to inspect the blocked queue and park on worker_cv_.
    std::this_thread::sleep_for(std::chrono::milliseconds{ 20 });

    {
        auto const lock = std::scoped_lock{ mutex };
        release_write = true;
    }
    cv.notify_all();

    local_data.shutdown();

    EXPECT_EQ(3, reads_done.load());
    EXPECT_GE(max_active_readers, 2);
}

TEST(LocalData, SupportsConcurrentFileIoMatchesPlatform)
{
#if defined(__linux__) || defined(__APPLE__)
    EXPECT_TRUE(tr::LocalData::supports_concurrent_file_io());
#elif defined(_WIN32)
    EXPECT_FALSE(tr::LocalData::supports_concurrent_file_io());
#endif
}

TEST(LocalData, SlowMoveDoesNotBlockOtherTorrentsIO)
{
    auto backend = std::make_unique<AsyncStubBackend>();
    auto move_entered = std::promise<void>{};
    auto move_entered_future = move_entered.get_future();
    auto release_move = std::promise<void>{};
    auto release_move_future = release_move.get_future().share();
    auto move_entered_once = std::atomic<bool>{ false };
    auto in_flight_moves = std::atomic<int>{ 0 };
    auto max_concurrent_moves = std::atomic<int>{ 0 };
    auto move1_done = std::atomic<bool>{ false };
    auto move3_done = std::atomic<bool>{ false };
    auto tor1_reads_done = std::atomic<int>{ 0 };
    auto tor1_read_before_move_done = std::atomic<bool>{ false };

    backend->on_move = [&](tr_torrent_id_t id,
                           std::string_view /*old_parent*/,
                           std::string_view /*parent*/,
                           std::string_view /*parent_name*/,
                           std::atomic<bool> const* /*cancel*/) -> tr_error_code_t
    {
        auto const current = in_flight_moves.fetch_add(1) + 1;
        auto prev_max = max_concurrent_moves.load();
        while (current > prev_max && !max_concurrent_moves.compare_exchange_weak(prev_max, current))
        {
        }

        if (id == 1 && !move_entered_once.exchange(true))
        {
            move_entered.set_value();
            release_move_future.wait_for(std::chrono::seconds{ 5 });
        }

        in_flight_moves.fetch_sub(1);
        return 0;
    };

    backend->on_read = [&](tr_torrent_id_t id, tr_byte_span_t /*span*/)
    {
        if (id == 1 && !move1_done.load())
        {
            tor1_read_before_move_done.store(true);
        }
    };

    auto local_data = tr::LocalData{ std::move(backend), 2U };

    local_data.move(
        1,
        "/old1",
        "/new1",
        "t1",
        [&](tr_torrent_id_t tor_id, tr_error const& error)
        {
            EXPECT_EQ(1, tor_id);
            EXPECT_FALSE(error);
            move1_done.store(true);
        });
    ASSERT_EQ(std::future_status::ready, move_entered_future.wait_for(std::chrono::seconds{ 5 }));

    local_data.move(
        3,
        "/old3",
        "/new3",
        "t3",
        [&](tr_torrent_id_t tor_id, tr_error const& error)
        {
            EXPECT_EQ(3, tor_id);
            EXPECT_FALSE(error);
            move3_done.store(true);
        });

    for (int i = 0; i < 100; ++i)
    {
        local_data.read(
            1,
            { .begin = 0U, .end = 16U },
            [&](tr_torrent_id_t, tr_byte_span_t, tr_error const& error, auto)
            {
                EXPECT_FALSE(error);
                tor1_reads_done.fetch_add(1);
            });
    }

    auto tor2_write_done = std::promise<void>{};
    auto tor2_write_future = tor2_write_done.get_future();
    auto tor2_read_done = std::promise<void>{};
    auto tor2_read_future = tor2_read_done.get_future();

    auto data2 = std::make_unique<tr::LocalData::BlockData>(16U, uint8_t{ 0x5AU });
    local_data.write(
        2,
        { .begin = 0U, .end = 16U },
        std::move(data2),
        [&](tr_torrent_id_t, tr_byte_span_t, tr_error const& error)
        {
            EXPECT_FALSE(error);
            tor2_write_done.set_value();
        });
    local_data.read(
        2,
        { .begin = 0U, .end = 16U },
        [&](tr_torrent_id_t, tr_byte_span_t, tr_error const& error, auto data)
        {
            EXPECT_FALSE(error);
            ASSERT_NE(data, nullptr);
            ASSERT_EQ(16U, std::size(*data));
            EXPECT_EQ(uint8_t{ 0x5AU }, (*data)[0]);
            tor2_read_done.set_value();
        });

    EXPECT_EQ(std::future_status::ready, tor2_write_future.wait_for(std::chrono::milliseconds{ 500 }));
    EXPECT_EQ(std::future_status::ready, tor2_read_future.wait_for(std::chrono::milliseconds{ 500 }));
    EXPECT_EQ(0, tor1_reads_done.load());
    EXPECT_EQ(1, max_concurrent_moves.load());

    release_move.set_value();
    local_data.shutdown();

    EXPECT_TRUE(move1_done.load());
    EXPECT_TRUE(move3_done.load());
    EXPECT_EQ(1, max_concurrent_moves.load());
    EXPECT_EQ(100, tor1_reads_done.load());
    EXPECT_FALSE(tor1_read_before_move_done.load());
}

TEST(LocalData, MoveWaitsForPriorWritesOnSameTorrent)
{
    auto backend = std::make_unique<AsyncStubBackend>();
    auto write_entered = std::promise<void>{};
    auto write_entered_future = write_entered.get_future();
    auto release_write = std::promise<void>{};
    auto release_write_future = release_write.get_future().share();
    auto write_backend_returned = std::atomic<bool>{ false };
    auto write_completed = std::atomic<bool>{ false };
    auto move_entered = std::atomic<bool>{ false };
    auto move_saw_write_backend_returned = std::atomic<bool>{ false };
    auto move_done = std::atomic<bool>{ false };

    backend->on_write = [&](tr_torrent_id_t /*tor_id*/, tr_byte_span_t /*span*/)
    {
        write_entered.set_value();
        release_write_future.wait_for(std::chrono::seconds{ 5 });
        write_backend_returned.store(true);
    };

    backend->on_move = [&](tr_torrent_id_t /*id*/,
                           std::string_view /*old_parent*/,
                           std::string_view /*parent*/,
                           std::string_view /*parent_name*/,
                           std::atomic<bool> const* /*cancel*/) -> tr_error_code_t
    {
        move_entered.store(true);
        move_saw_write_backend_returned.store(write_backend_returned.load());
        return 0;
    };

    auto local_data = tr::LocalData{ std::move(backend), 2U };
    auto data = std::make_unique<tr::LocalData::BlockData>(16U, uint8_t{ 0x11U });
    local_data.write(
        1,
        { .begin = 0U, .end = 16U },
        std::move(data),
        [&](tr_torrent_id_t, tr_byte_span_t, tr_error const& error)
        {
            EXPECT_FALSE(error);
            write_completed.store(true);
        });

    ASSERT_EQ(std::future_status::ready, write_entered_future.wait_for(std::chrono::seconds{ 5 }));

    local_data.move(
        1,
        "/old",
        "/new",
        "t1",
        [&](tr_torrent_id_t, tr_error const& error)
        {
            EXPECT_FALSE(error);
            move_done.store(true);
        });

    std::this_thread::sleep_for(std::chrono::milliseconds{ 30 });
    EXPECT_FALSE(move_entered.load());

    release_write.set_value();
    local_data.shutdown();

    EXPECT_TRUE(move_entered.load());
    EXPECT_TRUE(write_completed.load());
    EXPECT_TRUE(move_saw_write_backend_returned.load());
    EXPECT_TRUE(move_done.load());
}

TEST(LocalData, CancelMovesAbortsActiveAndQueuedMoves)
{
    auto backend = std::make_unique<AsyncStubBackend>();
    auto move1_entered = std::promise<void>{};
    auto move1_entered_future = move1_entered.get_future();
    auto move1_calls = std::atomic<int>{ 0 };
    auto move2_called = std::atomic<bool>{ false };
    auto cb1_err = std::atomic<tr_error_code_t>{ -1 };
    auto cb2_err = std::atomic<tr_error_code_t>{ -1 };
    auto cb3_err = std::atomic<tr_error_code_t>{ -1 };

    backend->on_move = [&](tr_torrent_id_t id,
                           std::string_view /*old_parent*/,
                           std::string_view /*parent*/,
                           std::string_view /*parent_name*/,
                           std::atomic<bool> const* cancel) -> tr_error_code_t
    {
        if (id == 1)
        {
            auto const call_num = move1_calls.fetch_add(1);
            if (call_num == 0)
            {
                move1_entered.set_value();
                auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{ 2 };
                while (std::chrono::steady_clock::now() < deadline)
                {
                    if (cancel != nullptr && cancel->load(std::memory_order_relaxed))
                    {
                        return ECANCELED;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds{ 5 });
                }
                return ETIMEDOUT;
            }
            move2_called.store(true);
            return 0;
        }
        return 0;
    };

    auto local_data = tr::LocalData{ std::move(backend), 2U };
    local_data.move(
        1,
        "/old1a",
        "/new1a",
        "t1",
        [&](tr_torrent_id_t, tr_error const& error) { cb1_err.store(error.code()); });
    ASSERT_EQ(std::future_status::ready, move1_entered_future.wait_for(std::chrono::seconds{ 5 }));

    local_data.move(
        1,
        "/old1b",
        "/new1b",
        "t1",
        [&](tr_torrent_id_t, tr_error const& error) { cb2_err.store(error.code()); });
    local_data.move(
        2,
        "/old2",
        "/new2",
        "t2",
        [&](tr_torrent_id_t, tr_error const& error) { cb3_err.store(error.code()); });

    auto const cancel_start = std::chrono::steady_clock::now();
    local_data.cancel_moves(1);
    auto const cancel_elapsed = std::chrono::steady_clock::now() - cancel_start;

    local_data.shutdown();

    EXPECT_LT(cancel_elapsed, std::chrono::milliseconds{ 500 });
    EXPECT_EQ(ECANCELED, cb1_err.load());
    EXPECT_EQ(ECANCELED, cb2_err.load());
    EXPECT_FALSE(move2_called.load());
    EXPECT_EQ(0, cb3_err.load());
}

TEST(LocalData, CloseTorrentDoesNotBlockOnActiveMove)
{
    auto backend = std::make_unique<AsyncStubBackend>();
    auto move_entered = std::promise<void>{};
    auto move_entered_future = move_entered.get_future();
    auto release_move = std::promise<void>{};
    auto release_move_future = release_move.get_future().share();
    auto close_called = std::atomic<bool>{ false };
    auto move_done = std::atomic<bool>{ false };

    backend->on_move = [&](tr_torrent_id_t id,
                           std::string_view /*old_parent*/,
                           std::string_view /*parent*/,
                           std::string_view /*parent_name*/,
                           std::atomic<bool> const* /*cancel*/) -> tr_error_code_t
    {
        if (id == 1)
        {
            move_entered.set_value();
            release_move_future.wait_for(std::chrono::seconds{ 2 });
        }
        return 0;
    };
    backend->on_close_torrent = [&](tr_torrent_id_t id)
    {
        if (id == 1)
        {
            close_called.store(true);
        }
    };

    auto local_data = tr::LocalData{ std::move(backend), 2U };
    local_data.move(
        1,
        "/old",
        "/new",
        "t1",
        [&](tr_torrent_id_t, tr_error const& error)
        {
            EXPECT_FALSE(error);
            move_done.store(true);
        });
    ASSERT_EQ(std::future_status::ready, move_entered_future.wait_for(std::chrono::seconds{ 5 }));

    auto const close_start = std::chrono::steady_clock::now();
    local_data.close_torrent(1);
    auto const close_elapsed = std::chrono::steady_clock::now() - close_start;

    EXPECT_LT(close_elapsed, std::chrono::milliseconds{ 500 });
    EXPECT_TRUE(close_called.load());

    release_move.set_value();
    local_data.shutdown();

    EXPECT_TRUE(move_done.load());
}