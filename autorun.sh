# sudo code . --no-sandbox --user-data-dir='./usr-data/'

# cmake -S . -B build -DPcapPlusPlus_ROOT=/home/njust/program/pcapplusplus-23.09-ubuntu-20.04-gcc-9.4.0-x86_64 -DPCAPPP_USE_PF_RING=ON
cmake --build build
# ./example-app /home/njust/下载/sessions.pcap
./example-app "$1"


# # 计时
# /usr/bin/time -v ./example-app "$1"
# tcpreplay --topspeed -i enp7s0 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"

sudo cmake -S . -B build -DPcapPlusPlus_ROOT=/home/njust/program/pfringPcapPlusPlus/LibPcapPlusPlus


# # 查看一个表有多少行
# SELECT count() FROM your_table

# # 删除表
# DROP TABLE default.numbers