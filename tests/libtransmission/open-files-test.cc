// This file copyright Transmission authors and contributors.
// It may be used under GPLv2 (SPDX: GPL-2.0-only), GPLv3 (SPDX: GPL-3.0-only),
// or any future license endorsed by Mnemosyne LLC.
// License text can be found in the licenses/ folder.

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <condition_variable>
#include <cstddef> // size_t
#include <cstdint> // uint64_t
#include <mutex>
#include <string_view>
#include <thread>
#include <vector>

#include <fmt/format.h>

#include <gtest/gtest.h>

#include <libtransmission/transmission.h>

#include <libtransmission/error.h>
#include <libtransmission/file.h>
#include <libtransmission/open-files.h>
#include <libtransmission/tr-strbuf.h>

#include "test-fixtures.h"

using namespace std::literals;

using OpenFilesTest = tr::test::SessionTest;

static auto constexpr PreallocateFull = tr_file_preallocation::Full;

TEST_F(OpenFilesTest, getCachedFailsIfNotCached)
{
    auto const fd = session_->openFiles().get(0, 0, false);
    EXPECT_FALSE(fd);
}

TEST_F(OpenFilesTest, getOpensIfNotCached)
{
    static auto constexpr Contents = "Hello, World!\n"sv;
    auto filename = tr_pathbuf{ sandboxDir(), "/test-file.txt" };
    createFileWithContents(filename, Contents);

    // confirm that it's not pre-cached
    EXPECT_FALSE(session_->openFiles().get(0, 0, false));

    // confirm that we can cache the file
    auto fd = session_->openFiles().get(0, 0, false, filename, PreallocateFull, std::size(Contents));
    EXPECT_TRUE(fd.has_value());
    assert(fd.has_value());
    EXPECT_NE(TR_BAD_SYS_FILE, *fd);

    // test the file contents to confirm that fd points to the right file
    auto buf = std::array<char, std::size(Contents) + 1>{};
    auto bytes_read = uint64_t{};
    EXPECT_TRUE(tr_sys_file_read_at(*fd, std::data(buf), std::size(Contents), 0, &bytes_read));
    auto const contents = std::string_view{ std::data(buf), static_cast<size_t>(bytes_read) };
    EXPECT_EQ(Contents, contents);
}

TEST_F(OpenFilesTest, getCacheSucceedsIfCached)
{
    static auto constexpr Contents = "Hello, World!\n"sv;
    auto filename = tr_pathbuf{ sandboxDir(), "/test-file.txt" };
    createFileWithContents(filename, Contents);

    EXPECT_FALSE(session_->openFiles().get(0, 0, false));
    EXPECT_TRUE(session_->openFiles().get(0, 0, false, filename, PreallocateFull, std::size(Contents)));
    EXPECT_TRUE(session_->openFiles().get(0, 0, false));
}

TEST_F(OpenFilesTest, getCachedReturnsTheSameFd)
{
    static auto constexpr Contents = "Hello, World!\n"sv;
    auto filename = tr_pathbuf{ sandboxDir(), "/test-file.txt" };
    createFileWithContents(filename, Contents);

    EXPECT_FALSE(session_->openFiles().get(0, 0, false));
    auto const fd1 = session_->openFiles().get(0, 0, false, filename, PreallocateFull, std::size(Contents));
    auto const fd2 = session_->openFiles().get(0, 0, false);
    EXPECT_TRUE(fd1.has_value());
    EXPECT_TRUE(fd2.has_value());
    assert(fd1.has_value());
    assert(fd2.has_value());
    EXPECT_EQ(*fd1, *fd2);
}

TEST_F(OpenFilesTest, getCachedFailsIfWrongPermissions)
{
    static auto constexpr Contents = "Hello, World!\n"sv;
    auto filename = tr_pathbuf{ sandboxDir(), "/test-file.txt" };
    createFileWithContents(filename, Contents);

    // cache it in ro mode
    EXPECT_FALSE(session_->openFiles().get(0, 0, false));
    EXPECT_TRUE(session_->openFiles().get(0, 0, false, filename, PreallocateFull, std::size(Contents)));

    // now try to get it in r/w mode
    EXPECT_TRUE(session_->openFiles().get(0, 0, false));
    EXPECT_FALSE(session_->openFiles().get(0, 0, true));
}

TEST_F(OpenFilesTest, opensInReadOnlyUnlessWritableIsRequested)
{
    static auto constexpr Contents = "Hello, World!\n"sv;
    auto filename = tr_pathbuf{ sandboxDir(), "/test-file.txt" };
    createFileWithContents(filename, Contents);

    // cache a file read-only mode
    auto fd = session_->openFiles().get(0, 0, false, filename, PreallocateFull, std::size(Contents));
    EXPECT_TRUE(fd.has_value());
    assert(fd.has_value());

    // confirm that writing to it fails
    auto error = tr_error{};
    EXPECT_FALSE(tr_sys_file_write(*fd, std::data(Contents), std::size(Contents), nullptr, &error));
    EXPECT_TRUE(error);
}

TEST_F(OpenFilesTest, createsMissingFileIfWriteRequested)
{
    static auto constexpr Contents = "Hello, World!\n"sv;
    auto filename = tr_pathbuf{ sandboxDir(), "/test-file.txt" };
    EXPECT_FALSE(tr_sys_path_exists(filename));

    auto fd = session_->openFiles().get(0, 0, false);
    EXPECT_FALSE(fd);
    EXPECT_FALSE(tr_sys_path_exists(filename));

    fd = session_->openFiles().get(0, 0, true, filename, PreallocateFull, std::size(Contents));
    EXPECT_TRUE(fd.has_value());
    assert(fd.has_value());
    EXPECT_NE(TR_BAD_SYS_FILE, *fd);
    EXPECT_TRUE(tr_sys_path_exists(filename));
}

TEST_F(OpenFilesTest, closeFileClosesTheFile)
{
    static auto constexpr Contents = "Hello, World!\n"sv;
    auto filename = tr_pathbuf{ sandboxDir(), "/test-file.txt" };
    createFileWithContents(filename, Contents);

    // cache a file read-only mode
    EXPECT_TRUE(session_->openFiles().get(0, 0, false, filename, PreallocateFull, std::size(Contents)));
    EXPECT_TRUE(session_->openFiles().get(0, 0, false));

    // close the file
    session_->openFiles().close_file(0, 0);

    // confirm that its fd is no longer cached
    EXPECT_FALSE(session_->openFiles().get(0, 0, false));
}

TEST_F(OpenFilesTest, closeTorrentClosesTheTorrentFiles)
{
    static auto constexpr Contents = "Hello, World!\n"sv;
    static auto constexpr TorId = tr_torrent_id_t{ 0 };

    auto filename = tr_pathbuf{ sandboxDir(), "/a.txt" };
    createFileWithContents(filename, Contents);
    EXPECT_TRUE(session_->openFiles().get(TorId, 1, false, filename, PreallocateFull, std::size(Contents)));

    filename.assign(sandboxDir(), "/b.txt");
    createFileWithContents(filename, Contents);
    EXPECT_TRUE(session_->openFiles().get(TorId, 3, false, filename, PreallocateFull, std::size(Contents)));

    // confirm that closing a different torrent does not affect these files
    session_->openFiles().close_torrent(TorId + 1);
    EXPECT_TRUE(session_->openFiles().get(TorId, 1, false));
    EXPECT_TRUE(session_->openFiles().get(TorId, 3, false));

    // confirm that closing this torrent closes and uncaches the files
    session_->openFiles().close_torrent(TorId);
    EXPECT_FALSE(session_->openFiles().get(TorId, 1, false));
    EXPECT_FALSE(session_->openFiles().get(TorId, 3, false));
}

TEST_F(OpenFilesTest, closesLeastRecentlyUsedFile)
{
    static auto constexpr Contents = "Hello, World!\n"sv;
    static auto constexpr TorId = tr_torrent_id_t{ 0 };
    static auto constexpr LargerThanCacheLimit = 100;

    // Walk through a number of files. Confirm that they all succeed
    // even when the number exhausts the cache size, and newer files
    // supplant older ones.
    for (int i = 0; i < LargerThanCacheLimit; ++i)
    {
        auto filename = tr_pathbuf{ sandboxDir(), fmt::format("/file-{:d}.txt"sv, i) };
        EXPECT_TRUE(session_->openFiles().get(TorId, i, true, filename, PreallocateFull, std::size(Contents)));
    }

    // Do a lookup-only for the files again *in the same order*. By following the
    // order, the first files we check will be the oldest from the last pass and
    // should have aged out. So we should have a nonzero number of failures; but
    // once we get a success, all the remaining should also succeed.
    auto results = std::array<bool, LargerThanCacheLimit>{};
    auto sorted = std::array<bool, LargerThanCacheLimit>{};
    for (int i = 0; i < LargerThanCacheLimit; ++i)
    {
        auto filename = tr_pathbuf{ sandboxDir(), fmt::format("/file-{:d}.txt"sv, i) };
        results[i] = static_cast<bool>(session_->openFiles().get(TorId, i, false));
    }
    sorted = results;
    std::ranges::sort(sorted);
    EXPECT_EQ(sorted, results);
    EXPECT_GT(std::ranges::count(results, true), 0);
}

TEST_F(OpenFilesTest, concurrentAcquireAndEviction)
{
    static constexpr auto TorId = tr_torrent_id_t{ 0 };
    static constexpr int FileCount = 120;
    static constexpr size_t FileSize = 64U;
    static constexpr int ThreadCount = 4;
    static constexpr int Iterations = 500;

    auto filenames = std::vector<std::string>{};
    filenames.reserve(FileCount);
    for (int i = 0; i < FileCount; ++i)
    {
        auto filename = tr_pathbuf{ sandboxDir(), fmt::format("/concurrent-{:d}.bin"sv, i) };
        auto init_buf = std::array<uint8_t, FileSize>{};
        for (size_t b = 0; b < 4U; ++b)
        {
            init_buf[b] = static_cast<uint8_t>((i * 13 + static_cast<int>(b) * 7 + 3) & 0xFF);
        }
        createFileWithContents(filename, std::data(init_buf), std::size(init_buf));
        filenames.emplace_back(filename.sv());
    }

    auto failures = std::atomic<int>{ 0 };
    auto threads = std::vector<std::thread>{};
    threads.reserve(ThreadCount);

    for (int tid = 0; tid < ThreadCount; ++tid)
    {
        threads.emplace_back(
            [&, tid]()
            {
                for (int iter = 0; iter < Iterations; ++iter)
                {
                    auto const file_idx = static_cast<tr_file_index_t>((tid * 37 + iter * 17) % FileCount);
                    auto const writable = (iter % 3) != 0;
                    auto handle = session_->openFiles().acquire(
                        TorId,
                        file_idx,
                        writable,
                        filenames[file_idx],
                        tr_file_preallocation::None,
                        FileSize);
                    if (!handle)
                    {
                        failures.fetch_add(1);
                        continue;
                    }

                    auto header = std::array<uint8_t, 4>{};
                    auto n_read = uint64_t{};
                    if (!tr_sys_file_read_at(*handle, std::data(header), std::size(header), 0U, &n_read) ||
                        n_read != std::size(header))
                    {
                        failures.fetch_add(1);
                        continue;
                    }

                    for (size_t b = 0; b < 4U; ++b)
                    {
                        auto const expected = static_cast<uint8_t>((static_cast<int>(file_idx) * 13 + static_cast<int>(b) * 7 + 3) & 0xFF);
                        if (header[b] != expected)
                        {
                            failures.fetch_add(1);
                        }
                    }

                    if (writable)
                    {
                        auto const marker = static_cast<uint8_t>((iter + 1) & 0xFF);
                        auto const payload = std::array<uint8_t, 4>{ marker, marker, marker, marker };
                        auto const offset = uint64_t{ 4U } + uint64_t{ static_cast<unsigned>(tid) } * 4U;
                        auto n_written = uint64_t{};
                        if (!tr_sys_file_write_at(*handle, std::data(payload), std::size(payload), offset, &n_written) ||
                            n_written != std::size(payload))
                        {
                            failures.fetch_add(1);
                        }
                    }

                    handle = {};

                    if ((iter % 25) == 0)
                    {
                        session_->openFiles().close_file(TorId, file_idx);
                    }
                }
            });
    }

    for (auto& thread : threads)
    {
        thread.join();
    }

    EXPECT_EQ(0, failures.load());

    for (int i = 0; i < FileCount; ++i)
    {
        auto handle = session_->openFiles().acquire(
            TorId,
            static_cast<tr_file_index_t>(i),
            false,
            filenames[i],
            tr_file_preallocation::None,
            FileSize);
        ASSERT_TRUE(handle);
        auto header = std::array<uint8_t, 4>{};
        auto n_read = uint64_t{};
        ASSERT_TRUE(tr_sys_file_read_at(*handle, std::data(header), std::size(header), 0U, &n_read));
        ASSERT_EQ(std::size(header), n_read);
        for (size_t b = 0; b < 4U; ++b)
        {
            EXPECT_EQ(static_cast<uint8_t>((i * 13 + static_cast<int>(b) * 7 + 3) & 0xFF), header[b]);
        }
    }
}

TEST_F(OpenFilesTest, concurrentCreateReportsCreatedOnce)
{
    static constexpr auto TorId = tr_torrent_id_t{ 42 };
    static constexpr int ThreadCount = 8;
    static constexpr uint64_t FileSize = 4096U;

    auto const filename = tr_pathbuf{ sandboxDir(), "/concurrent-create.bin" };
    ASSERT_FALSE(tr_sys_path_exists(filename));

    auto mutex = std::mutex{};
    auto cv = std::condition_variable{};
    auto ready = 0;
    auto go = false;

    auto created_count = std::atomic<int>{ 0 };
    auto fds = std::array<tr_sys_file_t, ThreadCount>{};
    fds.fill(TR_BAD_SYS_FILE);
    auto handles = std::array<tr_open_files::Handle, ThreadCount>{};

    auto threads = std::vector<std::thread>{};
    threads.reserve(ThreadCount);
    for (int i = 0; i < ThreadCount; ++i)
    {
        threads.emplace_back(
            [&, i]()
            {
                {
                    auto lock = std::unique_lock{ mutex };
                    ++ready;
                    cv.notify_all();
                    cv.wait(lock, [&]() { return go; });
                }

                auto created = false;
                auto handle = session_->openFiles().acquire(
                    TorId,
                    0U,
                    true,
                    filename,
                    tr_file_preallocation::Sparse,
                    FileSize,
                    &created);
                if (created)
                {
                    created_count.fetch_add(1);
                }
                if (handle)
                {
                    fds[static_cast<size_t>(i)] = handle.fd();
                }
                handles[static_cast<size_t>(i)] = std::move(handle);
            });
    }

    {
        auto lock = std::unique_lock{ mutex };
        ASSERT_TRUE(cv.wait_for(lock, std::chrono::seconds{ 5 }, [&]() { return ready == ThreadCount; }));
        go = true;
    }
    cv.notify_all();

    for (auto& thread : threads)
    {
        thread.join();
    }

    ASSERT_NE(TR_BAD_SYS_FILE, fds[0]);
    for (int i = 0; i < ThreadCount; ++i)
    {
        EXPECT_TRUE(handles[static_cast<size_t>(i)]);
        EXPECT_EQ(fds[0], fds[static_cast<size_t>(i)]);
    }
    EXPECT_EQ(1, created_count.load());
}
