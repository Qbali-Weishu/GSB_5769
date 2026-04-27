#!/bin/bash

echo "=== 停止靶机环境 ==="

# 停止并移除容器
docker-compose down

echo "靶机环境已停止"
