// This file Copyright (C) 2013-2022 Mnemosyne LLC.
// It may be used under GPLv2 (SPDX: GPL-2.0-only), GPLv3 (SPDX: GPL-3.0-only),
// or any future license endorsed by Mnemosyne LLC.
// License text can be found in the licenses/ folder.

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <future>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <libtransmission/transmission.h>

#include <libtransmission/block-info.h>
#include <libtransmission/error.h>
#include <libtransmission/file.h> // tr_sys_path_*()
#include <libtransmission/inout.h>
#include <libtransmission/quark.h>
#include <libtransmission/rpcimpl.h>
#include <libtransmission/session.h>
#include <libtransmission/torrent-files.h>
#include <libtransmission/torrent.h>
#include <libtransmission/tr-strbuf.h>
#include <libtransmission/variant.h>

#include "test-fixtures.h"

using namespace std::literals;

namespace tr::test
{

auto constexpr MaxWaitMsec = 5000;

class IncompleteDirTest
    : public SessionTest
    , public ::testing::WithParamInterface<std::pair<std::string, std::string>>
{
protected:
    void SetUp() override
    {
        if (auto* map = settings()->get_if<tr_variant::Map>(); map != nullptr)
        {
            auto const download_dir = GetParam().second;
            map->insert_or_assign(TR_KEY_download_dir, download_dir);
            auto const incomplete_dir = GetParam().first;
            map->insert_or_assign(TR_KEY_incomplete_dir, incomplete_dir);
            map->insert_or_assign(TR_KEY_incomplete_dir_enabled, true);
        }

        SessionTest::SetUp();
    }

    static auto constexpr MaxWaitMsec = 3000;
};

TEST_P(IncompleteDirTest, incompleteDir)
{
    std::string const download_dir = tr_sessionGetDownloadDir(session_);
    std::string const incomplete_dir = tr_sessionGetIncompleteDir(session_);

    // init an incomplete torrent.
    // the test zero_torrent will be missing its first piece.
    tr_sessionSetIncompleteFileNamingEnabled(session_, true);
    auto* const tor = zeroTorrentInit(ZeroTorrentState::Partial);
    auto path = tr_pathbuf{};

    path.assign(incomplete_dir, '/', tr_torrentFile(tor, 0).name, tr_torrent_files::PartialFileSuffix);
    EXPECT_EQ(path, tr_torrentFindFile(tor, 0));
    path.assign(incomplete_dir, '/', tr_torrentFile(tor, 1).name);
    EXPECT_EQ(path, tr_torrentFindFile(tor, 1));
    EXPECT_EQ(tor->piece_size(), tr_torrentStat(tor).left_until_done);

    auto completeness = TR_LEECH;
    tr_sessionSetCompletenessCallback(
        session_,
        [&completeness](tr_torrent_id_t const /*tor_id*/, tr_completeness const c, bool const /*was_running*/) noexcept
        { completeness = c; });

    struct TestIncompleteDirData
    {
        tr_session* session = {};
        tr_torrent* tor = {};
        tr_block_index_t block = {};
        tr_piece_index_t pieceIndex = {};
        std::vector<uint8_t> buf;
        bool done = {};
    };

    auto const test_incomplete_dir_threadfunc = [](TestIncompleteDirData* data) noexcept
    {
        auto& tor = *data->tor;
        if (tr_ioWrite(tor, data->session->openFiles(), tor.block_loc(data->block), data->buf) == 0)
        {
            data->tor->on_block_received(data->block);
        }

        data->done = true;
    };

    // now finish writing it
    {
        auto data = TestIncompleteDirData{};
        data.session = session_;
        data.tor = tor;

        auto const [begin, end] = tor->block_span_for_piece(data.pieceIndex);

        for (tr_block_index_t block_index = begin; block_index < end; ++block_index)
        {
            data.buf.resize(tr_block_info::BlockSize);
            std::ranges::fill(data.buf, '\0');
            data.block = block_index;
            data.done = false;
            session_->run_in_session_thread(test_incomplete_dir_threadfunc, &data);

            auto const test = [&data]()
            {
                return data.done;
            };
            EXPECT_TRUE(waitFor(test, MaxWaitMsec));
        }
    }

    blockingTorrentVerify(tor);
    EXPECT_EQ(0, tr_torrentStat(tor).left_until_done);

    auto test = [&completeness]()
    {
        return completeness != TR_LEECH;
    };
    EXPECT_TRUE(waitFor(test, MaxWaitMsec));
    EXPECT_EQ(TR_SEED, completeness);

    auto const n = tr_torrentFileCount(tor);
    for (tr_file_index_t i = 0; i < n; ++i)
    {
        auto const expected = tr_pathbuf{ download_dir, '/', tr_torrentFile(tor, i).name };
        EXPECT_EQ(expected, tr_torrentFindFile(tor, i));
    }

    // cleanup
    tr_torrentRemove(tor, true);
}

INSTANTIATE_TEST_SUITE_P(
    IncompleteDir,
    IncompleteDirTest,
    ::testing::Values(
        // what happens when incompleteDir is a subdir of downloadDir
        std::make_pair(std::string{ "Downloads/Incomplete" }, std::string{ "Downloads" }),
        // test what happens when downloadDir is a subdir of incompleteDir
        std::make_pair(std::string{ "Downloads" }, std::string{ "Downloads/Complete" }),
        // test what happens when downloadDir and incompleteDir are siblings
        std::make_pair(std::string{ "Incomplete" }, std::string{ "Downloads" })));

/***
****
***/

using MoveTest = SessionTest;

TEST_F(MoveTest, setLocation)
{
    auto const target_dir = tr_pathbuf{ session_->configDir(), "/target"sv };
    tr_sys_dir_create(target_dir, TR_SYS_DIR_CREATE_PARENTS, 0777, nullptr);

    // init a torrent.
    auto* const tor = zeroTorrentInit(ZeroTorrentState::Complete);
    blockingTorrentVerify(tor);
    EXPECT_EQ(0, tr_torrentStat(tor).left_until_done);

    // now move it
    auto state = -1;
    tr_torrentSetLocation(tor, target_dir, true, &state);
    auto test = [&state]()
    {
        return state == TR_LOC_DONE;
    };
    EXPECT_TRUE(waitFor(test, MaxWaitMsec));
    EXPECT_EQ(TR_LOC_DONE, state);

    // confirm the torrent is still complete after being moved
    blockingTorrentVerify(tor);
    EXPECT_EQ(0, tr_torrentStat(tor).left_until_done);

    // confirm the files really got moved
    sync();
    auto const n = tr_torrentFileCount(tor);
    for (tr_file_index_t i = 0; i < n; ++i)
    {
        auto const expected = tr_pathbuf{ target_dir, '/', tr_torrentFile(tor, i).name };
        EXPECT_EQ(expected, tr_torrentFindFile(tor, i));
    }

    // cleanup
    tr_torrentRemove(tor, true);
}

TEST_F(MoveTest, SessionAndRpcRemainResponsiveDuringSlowMove)
{
    if (session_->local_data.worker_count() == 0U)
    {
        GTEST_SKIP() << "Async move worker requires LocalData worker threads";
    }

    auto const target_dir = tr_pathbuf{ session_->configDir(), "/target_async"sv };
    tr_sys_dir_create(target_dir, TR_SYS_DIR_CREATE_PARENTS, 0777, nullptr);

    auto* const tor = zeroTorrentInit(ZeroTorrentState::Complete);
    blockingTorrentVerify(tor);
    ASSERT_EQ(0, tr_torrentStat(tor).left_until_done);

    auto move_started = std::promise<void>{};
    auto move_started_future = move_started.get_future();
    auto allow_finish = std::promise<void>{};
    auto allow_finish_future = allow_finish.get_future().share();
    auto hook_fired = std::atomic<bool>{ false };

    session_->local_data.set_before_move_hook(
        [&](tr_torrent_id_t tor_id, std::atomic<bool> const* cancel)
        {
            if (tor_id != tor->id() || hook_fired.exchange(true))
            {
                return;
            }

            move_started.set_value();
            auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{ 5 };
            while (std::chrono::steady_clock::now() < deadline)
            {
                if (allow_finish_future.wait_for(std::chrono::milliseconds{ 10 }) == std::future_status::ready)
                {
                    return;
                }
                if (cancel != nullptr && cancel->load(std::memory_order_relaxed))
                {
                    return;
                }
            }
        });

    auto state = -1;
    tr_torrentSetLocation(tor, target_dir, true, &state);
    ASSERT_EQ(std::future_status::ready, move_started_future.wait_for(std::chrono::seconds{ 3 }))
        << "Move hook did not fire";

    EXPECT_EQ(TR_LOC_MOVING, state);
    EXPECT_TRUE(tor->is_moving());
    EXPECT_FALSE(tor->client_can_download());
    EXPECT_FALSE(tor->client_can_upload());

    // Verify RPC torrent-get and session-get complete promptly while the move is blocked.
    {
        auto rpc_start = std::chrono::steady_clock::now();
        auto torrent_get_done = std::promise<bool>{};
        auto torrent_get_future = torrent_get_done.get_future();
        auto session_get_done = std::promise<bool>{};
        auto session_get_future = session_get_done.get_future();

        session_->run_in_session_thread(
            [&]()
            {
                tr_rpc_request_exec(
                    session_,
                    R"({"method":"torrent-get","arguments":{"fields":["id","name"]}})"sv,
                    [&](tr_variant&& resp)
                    {
                        auto const* const map = resp.get_if<tr_variant::Map>();
                        auto const result = map != nullptr ? map->value_if<std::string_view>(TR_KEY_result) : std::nullopt;
                        torrent_get_done.set_value(result == "success"sv);
                    });
                tr_rpc_request_exec(
                    session_,
                    R"({"method":"session-get"})"sv,
                    [&](tr_variant&& resp)
                    {
                        auto const* const map = resp.get_if<tr_variant::Map>();
                        auto const result = map != nullptr ? map->value_if<std::string_view>(TR_KEY_result) : std::nullopt;
                        session_get_done.set_value(result == "success"sv);
                    });
            });

        EXPECT_EQ(std::future_status::ready, torrent_get_future.wait_for(std::chrono::milliseconds{ 300 }));
        EXPECT_TRUE(torrent_get_future.get());
        EXPECT_EQ(std::future_status::ready, session_get_future.wait_for(std::chrono::milliseconds{ 300 }));
        EXPECT_TRUE(session_get_future.get());
        EXPECT_LT(std::chrono::steady_clock::now() - rpc_start, std::chrono::milliseconds{ 300 });
    }

    // Verify stopping the torrent does not block on the active move.
    {
        auto ping_done = std::promise<void>{};
        auto ping_future = ping_done.get_future();
        tr_torrentStop(tor);
        session_->run_in_session_thread([&]() { ping_done.set_value(); });
        EXPECT_EQ(std::future_status::ready, ping_future.wait_for(std::chrono::milliseconds{ 300 }));
    }

    // Verify renaming a moving torrent returns EBUSY promptly.
    {
        auto rename_err = std::promise<tr_error_code_t>{};
        auto rename_future = rename_err.get_future();
        tr_torrentRenamePath(
            tor,
            tor->name(),
            "renamed-while-moving",
            [&](tr_torrent_id_t, std::string_view, std::string_view, tr_error const& err)
            { rename_err.set_value(err.code()); });
        EXPECT_EQ(std::future_status::ready, rename_future.wait_for(std::chrono::milliseconds{ 300 }));
        EXPECT_EQ(EBUSY, rename_future.get());
    }

    session_->local_data.set_before_move_hook({});
    allow_finish.set_value();

    EXPECT_TRUE(waitFor([&state]() { return state == TR_LOC_DONE; }, MaxWaitMsec));
    EXPECT_EQ(TR_LOC_DONE, state);
    EXPECT_FALSE(tor->is_moving());

    blockingTorrentVerify(tor);
    EXPECT_EQ(0, tr_torrentStat(tor).left_until_done);

    auto const n = tr_torrentFileCount(tor);
    for (tr_file_index_t i = 0; i < n; ++i)
    {
        auto const expected = tr_pathbuf{ target_dir, '/', tr_torrentFile(tor, i).name };
        EXPECT_EQ(expected, tr_torrentFindFile(tor, i));
    }

    tr_torrentRemove(tor, true);
}

class AsyncIncompleteDirTest : public SessionTest
{
protected:
    void SetUp() override
    {
        if (auto* map = settings()->get_if<tr_variant::Map>(); map != nullptr)
        {
            map->insert_or_assign(TR_KEY_download_dir, "Downloads"sv);
            map->insert_or_assign(TR_KEY_incomplete_dir, "Incomplete"sv);
            map->insert_or_assign(TR_KEY_incomplete_dir_enabled, true);
        }

        SessionTest::SetUp();
    }
};

TEST_F(AsyncIncompleteDirTest, IncompleteDirCompletionMoveDoesNotBlockSession)
{
    if (session_->local_data.worker_count() == 0U)
    {
        GTEST_SKIP() << "Async move worker requires LocalData worker threads";
    }

    std::string const download_dir = tr_sessionGetDownloadDir(session_);
    std::string const incomplete_dir = tr_sessionGetIncompleteDir(session_);

    auto move_started = std::promise<void>{};
    auto move_started_future = move_started.get_future();
    auto allow_finish = std::promise<void>{};
    auto allow_finish_future = allow_finish.get_future().share();
    auto hook_fired = std::atomic<bool>{ false };
    auto completeness = std::atomic<tr_completeness>{ TR_LEECH };

    session_->local_data.set_before_move_hook(
        [&](tr_torrent_id_t, std::atomic<bool> const* cancel)
        {
            if (hook_fired.exchange(true))
            {
                return;
            }

            move_started.set_value();
            auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{ 5 };
            while (std::chrono::steady_clock::now() < deadline)
            {
                if (allow_finish_future.wait_for(std::chrono::milliseconds{ 10 }) == std::future_status::ready)
                {
                    return;
                }
                if (cancel != nullptr && cancel->load(std::memory_order_relaxed))
                {
                    return;
                }
            }
        });

    tr_sessionSetCompletenessCallback(
        session_,
        [&completeness](tr_torrent_id_t const /*tor_id*/, tr_completeness const c, bool const /*was_running*/) noexcept
        { completeness.store(c); });

    auto* const tor = zeroTorrentInit(ZeroTorrentState::Partial);

    auto const [begin, end] = tor->block_span_for_piece(0U);
    for (tr_block_index_t block_index = begin; block_index < end; ++block_index)
    {
        auto done = std::atomic<bool>{ false };
        auto buf = std::vector<uint8_t>(tr_block_info::BlockSize, uint8_t{ 0U });
        session_->run_in_session_thread(
            [&]()
            {
                if (tr_ioWrite(*tor, session_->openFiles(), tor->block_loc(block_index), buf) == 0)
                {
                    tor->on_block_received(block_index);
                }
                done.store(true);
            });
        ASSERT_TRUE(waitFor([&done]() { return done.load(); }, MaxWaitMsec));
    }

    blockingTorrentVerify(tor);

    ASSERT_EQ(std::future_status::ready, move_started_future.wait_for(std::chrono::seconds{ 3 }))
        << "Completion move hook did not fire";

    // Session thread and RPC must stay responsive while the completion move is blocked.
    {
        auto rpc_ok = std::promise<bool>{};
        auto rpc_future = rpc_ok.get_future();
        session_->run_in_session_thread(
            [&]()
            {
                tr_rpc_request_exec(
                    session_,
                    R"({"method":"torrent-get","arguments":{"fields":["id","name"]}})"sv,
                    [&](tr_variant&& resp)
                    {
                        auto const* const map = resp.get_if<tr_variant::Map>();
                        auto const result = map != nullptr ? map->value_if<std::string_view>(TR_KEY_result) : std::nullopt;
                        rpc_ok.set_value(result == "success"sv);
                    });
            });
        EXPECT_EQ(std::future_status::ready, rpc_future.wait_for(std::chrono::milliseconds{ 300 }));
        EXPECT_TRUE(rpc_future.get());
    }

    EXPECT_EQ(TR_LEECH, completeness.load());
    EXPECT_EQ(incomplete_dir, tr_torrentGetCurrentDir(tor));

    session_->local_data.set_before_move_hook({});
    allow_finish.set_value();

    EXPECT_TRUE(waitFor([&completeness]() { return completeness.load() == TR_SEED; }, MaxWaitMsec));
    EXPECT_EQ(download_dir, tr_torrentGetCurrentDir(tor));
    EXPECT_TRUE(std::empty(tor->incomplete_dir()));

    auto const n = tr_torrentFileCount(tor);
    for (tr_file_index_t i = 0; i < n; ++i)
    {
        auto const expected = tr_pathbuf{ download_dir, '/', tr_torrentFile(tor, i).name };
        EXPECT_EQ(expected, tr_torrentFindFile(tor, i));
    }

    tr_torrentRemove(tor, true);
}

TEST_F(MoveTest, RemoveTorrentCancelsInFlightMovePromptly)
{
    if (session_->local_data.worker_count() == 0U)
    {
        GTEST_SKIP() << "Async move worker requires LocalData worker threads";
    }

    auto const target_dir = tr_pathbuf{ session_->configDir(), "/target_remove"sv };
    tr_sys_dir_create(target_dir, TR_SYS_DIR_CREATE_PARENTS, 0777, nullptr);
    std::string const orig_dir = tr_sessionGetDownloadDir(session_);

    auto* const tor = zeroTorrentInit(ZeroTorrentState::Complete);
    blockingTorrentVerify(tor);
    auto file_subpaths = std::vector<std::string>{};
    for (tr_file_index_t i = 0, n = tr_torrentFileCount(tor); i < n; ++i)
    {
        file_subpaths.emplace_back(tr_torrentFile(tor, i).name);
    }

    auto move_started = std::promise<void>{};
    auto move_started_future = move_started.get_future();
    auto hook_fired = std::atomic<bool>{ false };

    session_->local_data.set_before_move_hook(
        [&](tr_torrent_id_t, std::atomic<bool> const* cancel)
        {
            if (hook_fired.exchange(true))
            {
                return;
            }

            move_started.set_value();
            auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{ 5 };
            while (std::chrono::steady_clock::now() < deadline)
            {
                if (cancel != nullptr && cancel->load(std::memory_order_relaxed))
                {
                    return;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{ 10 });
            }
        });

    auto state = -1;
    tr_torrentSetLocation(tor, target_dir, true, &state);
    ASSERT_EQ(std::future_status::ready, move_started_future.wait_for(std::chrono::seconds{ 3 }))
        << "Move hook did not fire";

    auto const start = std::chrono::steady_clock::now();
    tr_torrentRemove(tor, false);
    auto sync_done = std::promise<void>{};
    auto sync_future = sync_done.get_future();
    session_->run_in_session_thread([&]() { sync_done.set_value(); });
    ASSERT_EQ(std::future_status::ready, sync_future.wait_for(std::chrono::milliseconds{ 1000 }));
    auto const elapsed = std::chrono::steady_clock::now() - start;

    session_->local_data.set_before_move_hook({});

    EXPECT_LT(elapsed, std::chrono::milliseconds{ 1000 });
    EXPECT_EQ(TR_LOC_ERROR, state);

    for (auto const& subpath : file_subpaths)
    {
        auto const orig_path = tr_pathbuf{ orig_dir, '/', subpath };
        EXPECT_TRUE(tr_sys_path_exists(orig_path)) << orig_path;
    }
}

TEST_F(MoveTest, QueuedSetLocationAndVerifyDuringActiveMove)
{
    if (session_->local_data.worker_count() == 0U)
    {
        GTEST_SKIP() << "Async move worker requires LocalData worker threads";
    }

    auto const dir1 = tr_pathbuf{ session_->configDir(), "/target_q1"sv };
    auto const dir2 = tr_pathbuf{ session_->configDir(), "/target_q2"sv };
    tr_sys_dir_create(dir1, TR_SYS_DIR_CREATE_PARENTS, 0777, nullptr);
    tr_sys_dir_create(dir2, TR_SYS_DIR_CREATE_PARENTS, 0777, nullptr);

    auto* const tor = zeroTorrentInit(ZeroTorrentState::Complete);
    blockingTorrentVerify(tor);
    ASSERT_EQ(0, tr_torrentStat(tor).left_until_done);

    auto move1_started = std::promise<void>{};
    auto move1_started_future = move1_started.get_future();
    auto allow_finish = std::promise<void>{};
    auto allow_finish_future = allow_finish.get_future().share();
    auto hook_count = std::atomic<int>{ 0 };

    session_->local_data.set_before_move_hook(
        [&](tr_torrent_id_t, std::atomic<bool> const* cancel)
        {
            if (hook_count.fetch_add(1) != 0)
            {
                return;
            }

            move1_started.set_value();
            auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{ 5 };
            while (std::chrono::steady_clock::now() < deadline)
            {
                if (allow_finish_future.wait_for(std::chrono::milliseconds{ 10 }) == std::future_status::ready)
                {
                    return;
                }
                if (cancel != nullptr && cancel->load(std::memory_order_relaxed))
                {
                    return;
                }
            }
        });

    auto state1 = -1;
    auto state2 = -1;
    tr_torrentSetLocation(tor, dir1, true, &state1);
    ASSERT_EQ(std::future_status::ready, move1_started_future.wait_for(std::chrono::seconds{ 3 }))
        << "Move hook did not fire";

    tr_torrentSetLocation(tor, dir2, true, &state2);
    tr_torrentVerify(tor);

    EXPECT_EQ(TR_LOC_MOVING, state1);
    EXPECT_EQ(TR_LOC_MOVING, state2);

    allow_finish.set_value();

    EXPECT_TRUE(waitFor([&]() { return state1 == TR_LOC_DONE && state2 == TR_LOC_DONE; }, MaxWaitMsec));
    session_->local_data.set_before_move_hook({});

    EXPECT_TRUE(waitFor(
        [tor]()
        {
            auto const act = tr_torrentStat(tor).activity;
            return act != TR_STATUS_CHECK && act != TR_STATUS_CHECK_WAIT;
        },
        MaxWaitMsec));
    EXPECT_EQ(0, tr_torrentStat(tor).left_until_done);

    auto const n = tr_torrentFileCount(tor);
    for (tr_file_index_t i = 0; i < n; ++i)
    {
        auto const expected = tr_pathbuf{ dir2, '/', tr_torrentFile(tor, i).name };
        auto const unexpected = tr_pathbuf{ dir1, '/', tr_torrentFile(tor, i).name };
        EXPECT_TRUE(tr_sys_path_exists(expected)) << expected;
        EXPECT_FALSE(tr_sys_path_exists(unexpected)) << unexpected;
    }

    tr_torrentRemove(tor, true);
}

TEST_F(MoveTest, MoveFailureSetsLocalErrorAndStopsTorrent)
{
    auto const bad_target = tr_pathbuf{ session_->configDir(), "/not_a_dir"sv };
    auto fd = tr_sys_file_open(bad_target, TR_SYS_FILE_WRITE | TR_SYS_FILE_CREATE | TR_SYS_FILE_TRUNCATE, 0600);
    ASSERT_NE(TR_BAD_SYS_FILE, fd);
    tr_sys_file_close(fd);

    std::string const orig_dir = tr_sessionGetDownloadDir(session_);
    auto* const tor = zeroTorrentInit(ZeroTorrentState::Complete);
    blockingTorrentVerify(tor);

    auto state = -1;
    tr_torrentSetLocation(tor, bad_target, true, &state);
    ASSERT_TRUE(waitFor([&state]() { return state != -1 && state != TR_LOC_MOVING; }, MaxWaitMsec));

    EXPECT_EQ(TR_LOC_ERROR, state);
    EXPECT_TRUE(tor->error().is_local_error());
    EXPECT_FALSE(tor->is_running());
    EXPECT_FALSE(tor->is_moving());

    auto const n = tr_torrentFileCount(tor);
    for (tr_file_index_t i = 0; i < n; ++i)
    {
        auto const orig_path = tr_pathbuf{ orig_dir, '/', tr_torrentFile(tor, i).name };
        EXPECT_TRUE(tr_sys_path_exists(orig_path)) << orig_path;
    }

    tr_torrentRemove(tor, true);
}

TEST_F(MoveTest, CopyFileCooperativeCancelRemovesPartialDestination)
{
    auto const src = tr_pathbuf{ sandboxDir(), "/cancel_copy_src.bin"sv };
    auto const dst = tr_pathbuf{ sandboxDir(), "/cancel_copy_dst.bin"sv };

    {
        auto fd = tr_sys_file_open(src, TR_SYS_FILE_WRITE | TR_SYS_FILE_CREATE | TR_SYS_FILE_TRUNCATE, 0600);
        ASSERT_NE(TR_BAD_SYS_FILE, fd);
        auto const chunk = std::vector<char>(1024U * 1024U, 'Z');
        for (int i = 0; i < 8; ++i)
        {
            ASSERT_TRUE(tr_sys_file_write(fd, std::data(chunk), std::size(chunk), nullptr));
        }
        tr_sys_file_close(fd);
    }

    auto cancel = std::atomic<bool>{ true };
    auto error = tr_error{};
    EXPECT_FALSE(tr_sys_path_copy(src, dst, &error, &cancel));
    EXPECT_EQ(ECANCELED, error.code());
    EXPECT_FALSE(tr_sys_path_exists(dst));
    EXPECT_TRUE(tr_sys_path_exists(src));
}

} // namespace tr::test
