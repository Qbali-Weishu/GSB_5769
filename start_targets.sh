#!/bin/bash

echo "=== 启动多协议靶机环境 ==="

# 检查Docker是否安装
if ! command -v docker &> /dev/null; then
    echo "错误: Docker 未安装，请先安装 Docker 和 Docker Compose"
    exit 1
fi

if ! command -v docker-compose &> /dev/null; then
    echo "错误: Docker Compose 未安装，请先安装 Docker Compose"
    exit 1
fi

# 创建必要的目录
mkdir -p ssh-config
mkdir -p mysql-init
mkdir -p logs

# 启动Docker容器
echo "正在启动靶机容器..."
docker-compose up -d

echo "等待服务初始化..."
sleep 10

# 检查服务状态
echo "检查服务状态..."
docker-compose ps

echo ""
echo "=== 靶机环境启动完成 ==="
echo ""
echo "服务列表:"
echo "  SSH:    localhost:2222  (testuser / password123)"
echo "  MySQL:  localhost:3306  (root / root123, dbuser / dbpass, admin / admin123, guest / guest)"
echo "  Redis:  localhost:6379  (无用户名, 密码: redispass)"
echo "  FTP:    localhost:21    (ftpuser / ftppass)"
echo ""
echo "使用以下命令运行扫描:"
echo "  python3 weak_pass_scanner.py --targets targets.txt --protocols ssh,mysql,redis,ftp --users users.txt --passwords passwords.txt --threads 5 --timeout 3"
echo ""
