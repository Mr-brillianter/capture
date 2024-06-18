cmake -S . -B build -DPcapPlusPlus_ROOT=/home/njust/program/pcapplusplus-23.09-ubuntu-20.04-gcc-9.4.0-x86_64
cmake --build build
# ./example-app /home/njust/下载/sessions.pcap
./example-app "$1"


# # 计时
# /usr/bin/time -v ./example-app "$1"