#include "list.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "mem.h"
#include "os_memory.h"

namespace {

TEST(List, CreateAndDestroyWithNonZeroSize)
{
    const Memory *mem = os_memory();
    BS_List list;
    bs_list_init(&list, mem, sizeof(int), 10, std::memcmp);
    bs_list_free(&list);
}

TEST(List, CreateAndDestroyWithZeroSize)
{
    const Memory *mem = os_memory();
    BS_List list;
    bs_list_init(&list, mem, sizeof(int), 0, std::memcmp);
    bs_list_free(&list);
}

TEST(List, DeleteFromEmptyList)
{
    const Memory *mem = os_memory();
    BS_List list;
    bs_list_init(&list, mem, sizeof(int), 0, std::memcmp);
    const std::uint8_t data[sizeof(int)] = {0};
    bs_list_remove(&list, data, 0);
    bs_list_free(&list);
}

/** @brief An allocator that knows each block's size and can fail a realloc. */
struct Counted_Memory {
    std::uint32_t reallocs = 0;
    std::uint32_t fail_realloc = UINT32_MAX;
};

struct alignas(std::max_align_t) Counted_Block {
    std::uint32_t size;
};

void *_Nullable counted_malloc(void *_Nullable self, std::uint32_t size)
{
    Counted_Block *block = static_cast<Counted_Block *>(std::malloc(sizeof(Counted_Block) + size));
    if (block == nullptr) {
        return nullptr;
    }
    block->size = size;
    return block + 1;
}

void counted_dealloc(void *_Nullable self, void *_Nullable ptr)
{
    if (ptr != nullptr) {
        std::free(static_cast<Counted_Block *>(ptr) - 1);
    }
}

void *_Nullable counted_realloc(void *_Nullable self, void *_Nullable ptr, std::uint32_t new_size)
{
    Counted_Memory *counted = static_cast<Counted_Memory *>(self);
    if (counted->reallocs++ == counted->fail_realloc) {
        return nullptr;
    }
    void *moved = counted_malloc(self, new_size);
    if (moved != nullptr && ptr != nullptr) {
        std::memcpy(moved, ptr, std::min(new_size, (static_cast<Counted_Block *>(ptr) - 1)->size));
        counted_dealloc(self, ptr);
    }
    return moved;
}

std::uint32_t block_size(const void *_Nonnull ptr)
{
    return (static_cast<const Counted_Block *>(ptr) - 1)->size;
}

const Memory_Funcs counted_funcs = {counted_malloc, counted_realloc, counted_dealloc};

TEST(List, KeepsRoomForItsCapacityWhereShrinkingFails)
{
    Counted_Memory counted;
    const Memory mem = {&counted_funcs, &counted};
    BS_List list;
    ASSERT_EQ(bs_list_init(&list, &mem, sizeof(int), 8, std::memcmp), 1);

    for (int i = 0; i < 8; ++i) {
        ASSERT_TRUE(bs_list_add(&list, &i, sizeof(i), i));
    }

    // Remove until a removal shrinks the list, and fail its second realloc.
    for (int i = 0; i < 8 && counted.fail_realloc == UINT32_MAX; ++i) {
        if (list.n < list.capacity / 2) {
            counted.fail_realloc = counted.reallocs + 1;
        }
        ASSERT_TRUE(bs_list_remove(&list, &i, i));
    }
    ASSERT_NE(counted.fail_realloc, UINT32_MAX);

    ASSERT_NE(list.data, nullptr);
    EXPECT_GE(block_size(list.data), list.capacity * list.element_size);
    ASSERT_NE(list.ids, nullptr);
    EXPECT_GE(block_size(list.ids), list.capacity * sizeof(int));

    bs_list_free(&list);
}

}  // namespace
