#include <iostream>
#include <clickhouse/client.h>
#include<vector>
#include <chrono>
#include <thread>

using namespace clickhouse;
// #define NUM_ROWS 400000

int main()
{
    /// Initialize client connection.
    Client client(ClientOptions().SetHost("localhost"));

    /// Create a table.
    client.Execute(R"(CREATE TABLE IF NOT EXISTS default.packets (id1 UInt64, id2 
    UInt64,id3 UInt64,id4 UInt64, id5 UInt64,id6 UInt64,id7 UInt64, id8 UInt64,id9 UInt64,id10 UInt64, id11 UInt64,id12 UInt64,id13 UInt64
    ,id14 UInt64,id15 UInt64,id16 UInt64,id17 UInt64,id18 UInt64,id19 UInt64,id20 UInt64) 
    ENGINE = MergeTree()
    ORDER BY (id1,id2)
    )");

    auto initial_values = std::vector<uint64_t>(20000,200);//20000 (200,200,...)

    const int iterations = 40;
    const auto target_time_per_iteration = std::chrono::duration<double>(1.0 / iterations);
    for (size_t i = 0; i < iterations; i++)
    {
        auto iteration_start = std::chrono::high_resolution_clock::now();
        Block block;

        // auto id1 = std::make_shared<ColumnUInt64>(initial_values);
        // block.AppendColumn("id1"  , id1);

        // 循环从 1 到 20 创建 ColumnUInt64 对象并附加到 block
        for (int i = 1; i <= 20; ++i) {
            // 构建列名
            std::string column_name = "id" + std::to_string(i);

            // 创建 ColumnUInt64 的 shared_ptr ,
            auto column = std::make_shared<ColumnUInt64>(initial_values);
            // 将列添加到 block
            block.AppendColumn(column_name, column);
        }

        client.Insert("default.packets", block);

        auto iteration_end = std::chrono::high_resolution_clock::now();
        auto elapsed_time = std::chrono::duration_cast<std::chrono::duration<double>>(iteration_end - iteration_start).count();

        // 计算需要等待的时间，以达到目标迭代时间
        double sleep_time = target_time_per_iteration.count() - elapsed_time;
        if (sleep_time > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(static_cast<long>(sleep_time * 1000)));
        }
    }

    /// Select values inserted in the previous step.
    client.Select("SELECT * FROM default.packets", [] (const Block& block)
        {
                std::cout <<"GetRowCount  "<< block.GetRowCount()<< "\n";
        }
    );

    /// Delete table.
    client.Execute("DROP TABLE default.packets");

    return 0;
}