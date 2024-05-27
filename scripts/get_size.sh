#!/bin/bash

# 这个程序是将对应的locate .pcap>pcap_assets.txt，然后将pcap文件大小追加到每行路径末尾
# 检查是否有足够的参数
if [ "$#" -ne 2 ]; then
    echo "Usage: $0 input_file output_file"
    exit 1
fi

input_file="$1"
output_file="$2"

# 创建一个新的临时文件来存储结果，使用输出文件名作为模板
temp_file=".${output_file}.tmp"

# 读取原始文件，处理每一行
while IFS= read -r line; do
    # 获取文件的绝对路径
    file_path="$line"
    # 计算文件大小，并转换为人类可读的格式（例如KB, MB等）
    file_size=$(du -h "$file_path" | cut -f1)

    # 将路径和大小合并，格式化输出到临时文件
    echo "$file_path  $file_size" >> "$temp_file"
done < "$input_file"

# 移动临时文件为指定的输出文件
mv "$temp_file" "$output_file"

echo "文件大小已追加到每行末尾并保存为 $output_file"