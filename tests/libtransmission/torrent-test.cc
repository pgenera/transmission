// This file Copyright © Mnemosyne LLC.
// It may be used under GPLv2 (SPDX: GPL-2.0-only), GPLv3 (SPDX: GPL-3.0-only),
// or any future license endorsed by Mnemosyne LLC.
// License text can be found in the licenses/ folder.

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <libtransmission/transmission.h>

#include <libtransmission/file.h>
#include <libtransmission/local-data.h>
#include <libtransmission/log.h>
#include <libtransmission/session.h>
#include <libtransmission/torrent.h>
#include <libtransmission/verify.h>

#include "test-fixtures.h"

using TorrentTest = tr::test::SessionTest;

namespace
{
auto constexpr TorFilenames = std::array{
    "Android-x86 8.1 r6 iso.torrent"sv,
    "debian-11.2.0-amd64-DVD-1.iso.torrent"sv,
    "ubuntu-18.04.6-desktop-amd64.iso.torrent"sv,
    "ubuntu-20.04.4-desktop-amd64.iso.torrent"sv,
};

[[nodiscard]] std::future<std::vector<tr_stat>> statAsync(tr_session* const session)
{
    // shared, so that a callback that runs after the caller stops waiting still has its promise
    auto const promise = std::make_shared<std::promise<std::vector<tr_stat>>>();
    auto future = promise->get_future();
    tr_torrentStatAsync(session, [promise](std::vector<tr_stat> stats) { promise->set_value(std::move(stats)); });
    return future;
}
} // namespace

TEST_F(TorrentTest, queueMoveUp)
{
    static constexpr auto ExpectedQueuePosition = std::array{ 0, 1, 3, 2 };
    auto ctor = tr_ctor{ session_ };
    auto torrents = std::array<tr_torrent*, TorFilenames.size()>{};
    std::ranges::transform(
        TorFilenames,
        torrents.begin(),
        [this](auto const filename) { return torrentInitFromFile(filename); });
    auto const move_torrents = std::array{ torrents[0], torrents[1], torrents[3] };

    // Pre-test sanity checks
    for (size_t i = 0; i < torrents.size(); ++i)
    {
        ASSERT_EQ(i, torrents[i]->queue_position());
        ASSERT_EQ(i + 1U, torrents[i]->id());
    }

    tr_torrent::queue_move_up(move_torrents);

    for (size_t i = 0; i < ExpectedQueuePosition.size(); ++i)
    {
        EXPECT_EQ(ExpectedQueuePosition[i], torrents[i]->queue_position()) << i;
    }
}

TEST_F(TorrentTest, queueMoveDown)
{
    static constexpr auto ExpectedQueuePosition = std::array{ 1, 0, 2, 3 };
    auto ctor = tr_ctor{ session_ };
    auto torrents = std::array<tr_torrent*, TorFilenames.size()>{};
    std::ranges::transform(
        TorFilenames,
        torrents.begin(),
        [this](auto const filename) { return torrentInitFromFile(filename); });
    auto const move_torrents = std::array{ torrents[0], torrents[2], torrents[3] };

    // Pre-test sanity checks
    for (size_t i = 0; i < torrents.size(); ++i)
    {
        ASSERT_EQ(i, torrents[i]->queue_position());
        ASSERT_EQ(i + 1U, torrents[i]->id());
    }

    tr_torrent::queue_move_down(move_torrents);

    for (size_t i = 0; i < ExpectedQueuePosition.size(); ++i)
    {
        EXPECT_EQ(ExpectedQueuePosition[i], torrents[i]->queue_position()) << i;
    }
}

TEST_F(TorrentTest, queueMoveTop)
{
    static constexpr auto ExpectedQueuePosition = std::array{ 0, 3, 1, 2 };
    auto ctor = tr_ctor{ session_ };
    auto torrents = std::array<tr_torrent*, TorFilenames.size()>{};
    std::ranges::transform(
        TorFilenames,
        torrents.begin(),
        [this](auto const filename) { return torrentInitFromFile(filename); });
    auto const move_torrents = std::array{ torrents[0], torrents[2], torrents[3] };

    // Pre-test sanity checks
    for (size_t i = 0; i < torrents.size(); ++i)
    {
        ASSERT_EQ(i, torrents[i]->queue_position());
        ASSERT_EQ(i + 1U, torrents[i]->id());
    }

    tr_torrent::queue_move_top(move_torrents);

    for (size_t i = 0; i < ExpectedQueuePosition.size(); ++i)
    {
        EXPECT_EQ(ExpectedQueuePosition[i], torrents[i]->queue_position()) << i;
    }
}

TEST_F(TorrentTest, queueMoveBottom)
{
    static constexpr auto ExpectedQueuePosition = std::array{ 1, 2, 0, 3 };
    auto ctor = tr_ctor{ session_ };
    auto torrents = std::array<tr_torrent*, TorFilenames.size()>{};
    std::ranges::transform(
        TorFilenames,
        torrents.begin(),
        [this](auto const filename) { return torrentInitFromFile(filename); });
    auto const move_torrents = std::array{ torrents[0], torrents[1], torrents[3] };

    // Pre-test sanity checks
    for (size_t i = 0; i < torrents.size(); ++i)
    {
        ASSERT_EQ(i, torrents[i]->queue_position());
        ASSERT_EQ(i + 1U, torrents[i]->id());
    }

    tr_torrent::queue_move_bottom(move_torrents);

    for (size_t i = 0; i < ExpectedQueuePosition.size(); ++i)
    {
        EXPECT_EQ(ExpectedQueuePosition[i], torrents[i]->queue_position()) << i;
    }
}

TEST_F(TorrentTest, statAsyncCallsBackOnTheSessionThread)
{
    auto const on_session_thread = std::make_shared<std::promise<bool>>();
    auto future = on_session_thread->get_future();
    tr_torrentStatAsync(
        session_,
        [session = session_, on_session_thread](std::vector<tr_stat> const& /*stats*/)
        { on_session_thread->set_value(session->am_in_session_thread()); });

    ASSERT_EQ(std::future_status::ready, future.wait_for(5s));
    EXPECT_TRUE(future.get());
}

TEST_F(TorrentTest, statAsyncRunsAfterQueuedWork)
{
    auto* const tor = zeroTorrentInit(ZeroTorrentState::Complete);
    ASSERT_NE(nullptr, tor);
    tr_torrentStartNow(tor);
    ASSERT_EQ(TR_STATUS_SEED, tr_torrentStat(tor).activity);

    // Hold the session thread, so that the stop is still queued when the stats are requested.
    auto release = std::promise<void>{};
    session_->queue_session_thread([released = release.get_future().share()] { released.wait(); });
    tr_torrentStop(tor);
    EXPECT_EQ(TR_STATUS_SEED, tr_torrentStat(tor).activity); // a synchronous stat runs ahead of the stop
    auto future = statAsync(session_);
    release.set_value();

    ASSERT_EQ(std::future_status::ready, future.wait_for(5s));
    auto const stats = future.get();
    ASSERT_EQ(1U, std::size(stats));
    EXPECT_EQ(TR_STATUS_STOPPED, stats.front().activity);

    tr_torrentRemove(tor, false);
}

TEST_F(TorrentTest, statAsyncReportsEveryTorrentById)
{
    auto torrents = std::array<tr_torrent*, TorFilenames.size()>{};
    std::ranges::transform(
        TorFilenames,
        torrents.begin(),
        [this](auto const filename) { return torrentInitFromFile(filename); });

    auto future = statAsync(session_);
    ASSERT_EQ(std::future_status::ready, future.wait_for(5s));
    auto stats = future.get();
    ASSERT_EQ(std::size(torrents), std::size(stats));
    for (auto const* const tor : torrents)
    {
        auto const iter = std::ranges::find(stats, tor->id(), &tr_stat::id);
        ASSERT_NE(std::end(stats), iter);
        EXPECT_EQ(tor->total_size(), iter->size_when_done); // each torrent has a different size
    }

    // the request queues behind the removal
    auto const removed_id = torrents.front()->id();
    tr_torrentRemove(torrents.front(), false);
    future = statAsync(session_);
    ASSERT_EQ(std::future_status::ready, future.wait_for(5s));
    stats = future.get();
    EXPECT_EQ(std::size(torrents) - 1U, std::size(stats));
    EXPECT_EQ(std::end(stats), std::ranges::find(stats, removed_id, &tr_stat::id));
}

TEST_F(TorrentTest, statAsyncIgnoresAnEmptyCallback)
{
    auto const old_level = tr_logGetLevel();
    tr_logClearQueue();
    tr_logSetLevel(TR_LOG_WARN);
    tr_logSetQueueEnabled(true);

    tr_torrentStatAsync(session_, {});
    auto const msgs = tr_logGetQueue();
    EXPECT_NE(std::end(msgs), std::ranges::find(msgs, "callback != nullptr"sv, &tr_log_message::message));

    // the session thread survives to answer the next request
    auto future = statAsync(session_);
    ASSERT_EQ(std::future_status::ready, future.wait_for(5s));
    EXPECT_TRUE(std::empty(future.get()));

    tr_logSetQueueEnabled(false);
    tr_logSetLevel(old_level);
}

TEST_F(TorrentTest, parallelVerifyValidCorruptMissingAndAbort)
{
    auto* const tor = zeroTorrentInit(ZeroTorrentState::Partial);
    ASSERT_NE(nullptr, tor);
    ASSERT_EQ(33U, tor->piece_count());

    EXPECT_FALSE(tor->has_piece(0U));
    for (tr_piece_index_t piece = 1U; piece < tor->piece_count(); ++piece)
    {
        EXPECT_TRUE(tor->has_piece(piece)) << piece;
    }

    auto const last_file_idx = tor->file_count() - 1U;
    auto const last_file = tor->find_file(last_file_idx);
    ASSERT_TRUE(last_file.has_value());
    EXPECT_TRUE(tr_sys_path_remove(last_file->filename()));

    blockingTorrentVerify(tor);

    EXPECT_FALSE(tor->has_piece(0U));
    for (tr_piece_index_t piece = 1U; piece < tor->piece_count() - 1U; ++piece)
    {
        EXPECT_TRUE(tor->has_piece(piece)) << piece;
    }
    EXPECT_FALSE(tor->has_piece(tor->piece_count() - 1U));

    struct AbortState
    {
        std::atomic<bool> started_signaled = false;
        std::atomic<bool> aborted = false;
        std::atomic<int> checked_count = 0;
        std::promise<void> started;
        std::promise<void> done;
    };

    struct AbortMediator final : public tr_verify_worker::Mediator
    {
        AbortMediator(tr_torrent* t, std::shared_ptr<AbortState> state)
            : tor_{ t }
            , state_{ std::move(state) }
        {
        }

        [[nodiscard]] tr_torrent_metainfo const& metainfo() const override
        {
            return tor_->metainfo();
        }

        [[nodiscard]] std::optional<std::string> find_file(tr_file_index_t file_index) const override
        {
            if (auto const found = tor_->find_file(file_index); found.has_value())
            {
                return std::string{ found->filename().sv() };
            }
            return std::nullopt;
        }

        void on_verify_queued() override
        {
        }

        void on_verify_started() override
        {
        }

        void on_piece_checked(tr_piece_index_t piece, bool /*has_piece*/) override
        {
            state_->checked_count.fetch_add(1);
            if (piece == 0U && !state_->started_signaled.exchange(true))
            {
                state_->started.set_value();
            }
            std::this_thread::sleep_for(15ms);
        }

        void on_verify_done(bool was_aborted) override
        {
            state_->aborted.store(was_aborted);
            state_->done.set_value();
        }

        tr_torrent* tor_;
        std::shared_ptr<AbortState> state_;
    };

    auto worker = tr_verify_worker{};
    auto state = std::make_shared<AbortState>();
    auto started_future = state->started.get_future();
    auto done_future = state->done.get_future();
    auto mediator = std::make_unique<AbortMediator>(tor, state);

    worker.add(std::move(mediator), TR_PRI_NORMAL);
    ASSERT_EQ(std::future_status::ready, started_future.wait_for(5s));
    worker.remove(tor->info_hash());
    ASSERT_EQ(std::future_status::ready, done_future.wait_for(5s));

    EXPECT_TRUE(state->aborted.load());
    EXPECT_LT(state->checked_count.load(), static_cast<int>(tor->piece_count()));
}

TEST_F(TorrentTest, asyncWriteAndPieceTestLifecycle)
{
    auto* const tor = zeroTorrentInit(ZeroTorrentState::NoFiles);
    ASSERT_NE(nullptr, tor);
    auto const tor_id = tor->id();

    auto mutex = std::mutex{};
    auto cv = std::condition_variable{};
    auto completed_pieces = std::vector<tr_piece_index_t>{};
    auto bad_pieces = std::vector<tr_piece_index_t>{};

    auto const completed_conn = tor->piece_completed_.connect(
        [&](tr_torrent* /*t*/, tr_piece_index_t piece)
        {
            {
                auto const lock = std::scoped_lock{ mutex };
                completed_pieces.push_back(piece);
            }
            cv.notify_all();
        });
    auto const bad_conn = tor->got_bad_piece_.connect(
        [&](tr_torrent* /*t*/, tr_piece_index_t piece)
        {
            {
                auto const lock = std::scoped_lock{ mutex };
                bad_pieces.push_back(piece);
            }
            cv.notify_all();
        });
    (void)completed_conn;
    (void)bad_conn;

    auto const write_piece = [this, tor_id](tr_piece_index_t piece, uint8_t fill_byte)
    {
        auto* const sess = session_;
        sess->run_in_session_thread(
            [sess, tor_id, piece, fill_byte]()
            {
                auto* const t = sess->torrents().get(tor_id);
                ASSERT_NE(nullptr, t);
                auto const span = t->block_span_for_piece(piece);
                for (auto block = span.begin; block < span.end; ++block)
                {
                    auto const byte_span = t->block_info().byte_span_for_block(block);
                    auto const len = static_cast<size_t>(byte_span.end - byte_span.begin);
                    auto data = std::make_unique<tr::LocalData::BlockData>(len, fill_byte);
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
    };

    write_piece(0U, 0x00U);
    {
        auto lock = std::unique_lock{ mutex };
        ASSERT_TRUE(
            cv.wait_for(
                lock,
                5s,
                [&]() { return std::ranges::find(completed_pieces, tr_piece_index_t{ 0U }) != std::end(completed_pieces); }));
    }

    auto const query_piece_state = [this, tor_id](tr_piece_index_t piece)
    {
        struct State
        {
            bool has_piece = false;
            bool checked = false;
            bool has_first_block = false;
        };
        auto promise = std::make_shared<std::promise<State>>();
        auto future = promise->get_future();
        auto* const sess = session_;
        sess->run_in_session_thread(
            [sess, tor_id, piece, promise]()
            {
                auto* const t = sess->torrents().get(tor_id);
                if (t == nullptr)
                {
                    promise->set_value({});
                    return;
                }
                auto const first_block = t->block_span_for_piece(piece).begin;
                promise->set_value(
                    { .has_piece = t->has_piece(piece),
                      .checked = t->is_piece_checked(piece),
                      .has_first_block = t->has_block(first_block) });
            });
        EXPECT_EQ(std::future_status::ready, future.wait_for(5s));
        return future.get();
    };

    auto const piece0_state = query_piece_state(0U);
    EXPECT_TRUE(piece0_state.has_piece);
    EXPECT_TRUE(piece0_state.checked);

    write_piece(1U, 0xAAU);
    {
        auto lock = std::unique_lock{ mutex };
        ASSERT_TRUE(
            cv.wait_for(
                lock,
                5s,
                [&]() { return std::ranges::find(bad_pieces, tr_piece_index_t{ 1U }) != std::end(bad_pieces); }));
    }

    auto const piece1_state = query_piece_state(1U);
    EXPECT_FALSE(piece1_state.has_piece);
    EXPECT_FALSE(piece1_state.has_first_block);
}
