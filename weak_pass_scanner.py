#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import json
import logging
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Tuple

import paramiko
import pymysql
import redis


class ProtocolScanner:
    """各种协议的登录验证器"""
    
    def __init__(self, timeout: int = 5):
        self.timeout = timeout
        self.logger = logging.getLogger(__name__)
    
    def test_ssh(self, host: str, port: int, username: str, password: str) -> bool:
        """测试SSH连接"""
        try:
            ssh_client = paramiko.SSHClient()
            ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh_client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=self.timeout,
                banner_timeout=self.timeout,
                auth_timeout=self.timeout
            )
            ssh_client.close()
            return True
        except paramiko.AuthenticationException:
            return False
        except Exception as e:
            self.logger.debug(f"SSH连接错误 {host}:{port} - {e}")
            return False
    
    def test_mysql(self, host: str, port: int, username: str, password: str) -> bool:
        """测试MySQL连接"""
        try:
            connection = pymysql.connect(
                host=host,
                port=port,
                user=username,
                password=password,
                connect_timeout=self.timeout,
                cursorclass=pymysql.cursors.DictCursor
            )
            connection.close()
            return True
        except pymysql.err.OperationalError as e:
            if "Access denied" in str(e):
                return False
            self.logger.debug(f"MySQL连接错误 {host}:{port} - {e}")
            return False
        except Exception as e:
            self.logger.debug(f"MySQL连接错误 {host}:{port} - {e}")
            return False
    
    def test_redis(self, host: str, port: int, username: str, password: str) -> bool:
        """测试Redis连接"""
        try:
            r = redis.Redis(
                host=host,
                port=port,
                password=password if password else None,
                decode_responses=True,
                socket_timeout=self.timeout,
                socket_connect_timeout=self.timeout
            )
            r.ping()
            r.close()
            return True
        except redis.AuthenticationError:
            return False
        except redis.ResponseError as e:
            if "NOAUTH" in str(e) or "wrong password" in str(e).lower():
                return False
            self.logger.debug(f"Redis连接错误 {host}:{port} - {e}")
            return False
        except Exception as e:
            self.logger.debug(f"Redis连接错误 {host}:{port} - {e}")
            return False
    
    def test_ftp(self, host: str, port: int, username: str, password: str) -> bool:
        """测试FTP连接"""
        import ftplib
        try:
            ftp = ftplib.FTP()
            ftp.connect(host, port, timeout=self.timeout)
            ftp.login(username, password)
            ftp.quit()
            return True
        except ftplib.error_perm:
            return False
        except Exception as e:
            self.logger.debug(f"FTP连接错误 {host}:{port} - {e}")
            return False
    
    def test_rdp(self, host: str, port: int, username: str, password: str) -> bool:
        """测试RDP连接"""
        try:
            from pywintypes import error as pywin_error
            from win32api import error as win32_error
            import win32ts
            
            return False
        except ImportError:
            self.logger.warning("RDP扫描需要安装pywin32库，但该库仅在Windows环境下可用")
            return False
        except Exception as e:
            self.logger.debug(f"RDP连接错误 {host}:{port} - {e}")
            return False


class WeakPasswordScanner:
    """弱口令扫描器"""
    
    def __init__(
        self,
        targets_file: str,
        protocols: List[str],
        users_file: str,
        passwords_file: str,
        threads: int,
        timeout: int,
        output_dir: str = "./logs"
    ):
        self.targets_file = targets_file
        self.protocols = protocols
        self.users_file = users_file
        self.passwords_file = passwords_file
        self.threads = threads
        self.timeout = timeout
        self.output_dir = output_dir
        self.scanner = ProtocolScanner(timeout=timeout)
        self.successful_logins: List[dict] = []
        self.lock = threading.Lock()
        self._setup_logging()
    
    def _setup_logging(self):
        """设置日志"""
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_file = os.path.join(self.output_dir, f"scan_result_{timestamp}.log")
        self.result_file = os.path.join(self.output_dir, f"successful_logins_{timestamp}.json")
        
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(self.log_file),
                logging.StreamHandler(sys.stdout)
            ]
        )
        self.logger = logging.getLogger(__name__)
    
    def _load_targets(self) -> List[Tuple[str, int, str]]:
        """加载目标列表"""
        targets = []
        with open(self.targets_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                parts = line.split()
                if len(parts) >= 3:
                    host = parts[0]
                    port = int(parts[1])
                    protocol = parts[2].lower()
                    targets.append((host, port, protocol))
        
        return targets
    
    def _load_users(self) -> List[str]:
        """加载用户名字典"""
        users = []
        with open(self.users_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    users.append(line)
        return users
    
    def _load_passwords(self) -> List[str]:
        """加载密码字典"""
        passwords = []
        with open(self.passwords_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    passwords.append(line)
        return passwords
    
    def _test_login(self, host: str, port: int, protocol: str, username: str, password: str) -> Tuple[bool, str]:
        """测试单个登录"""
        try:
            if protocol == 'ssh':
                return self.scanner.test_ssh(host, port, username, password), f"{host}:{port}:{protocol}:{username}:{password}"
            elif protocol == 'mysql':
                return self.scanner.test_mysql(host, port, username, password), f"{host}:{port}:{protocol}:{username}:{password}"
            elif protocol == 'redis':
                return self.scanner.test_redis(host, port, username, password), f"{host}:{port}:{protocol}:{username}:{password}"
            elif protocol == 'ftp':
                return self.scanner.test_ftp(host, port, username, password), f"{host}:{port}:{protocol}:{username}:{password}"
            elif protocol == 'rdp':
                return self.scanner.test_rdp(host, port, username, password), f"{host}:{port}:{protocol}:{username}:{password}"
            else:
                self.logger.warning(f"不支持的协议: {protocol}")
                return False, f"{host}:{port}:{protocol}:{username}:{password}"
        except Exception as e:
            self.logger.error(f"测试登录错误: {e}")
            return False, f"{host}:{port}:{protocol}:{username}:{password}"
    
    def _record_success(self, host: str, port: int, protocol: str, username: str, password: str):
        """记录成功的登录"""
        login_info = {
            "host": host,
            "port": port,
            "protocol": protocol,
            "username": username,
            "password": password,
            "timestamp": datetime.now().isoformat()
        }
        
        with self.lock:
            self.successful_logins.append(login_info)
        
        self.logger.info(f"发现弱口令! {protocol}://{host}:{port} - {username}:{password}")
        
        with open(self.result_file, 'w', encoding='utf-8') as f:
            json.dump(self.successful_logins, f, ensure_ascii=False, indent=2)
    
    def scan(self):
        """开始扫描"""
        self.logger.info("开始弱口令扫描...")
        self.logger.info(f"目标文件: {self.targets_file}")
        self.logger.info(f"协议列表: {self.protocols}")
        self.logger.info(f"用户名字典: {self.users_file}")
        self.logger.info(f"密码字典: {self.passwords_file}")
        self.logger.info(f"并发线程数: {self.threads}")
        self.logger.info(f"连接超时: {self.timeout}秒")
        
        targets = self._load_targets()
        users = self._load_users()
        passwords = self._load_passwords()
        
        self.logger.info(f"加载目标: {len(targets)} 个")
        self.logger.info(f"加载用户名: {len(users)} 个")
        self.logger.info(f"加载密码: {len(passwords)} 个")
        
        tasks = []
        for host, port, protocol in targets:
            if protocol not in self.protocols:
                continue
            
            if protocol == 'redis':
                for password in passwords:
                    tasks.append((host, port, protocol, "", password))
            else:
                for username in users:
                    for password in passwords:
                        tasks.append((host, port, protocol, username, password))
        
        self.logger.info(f"总共需要尝试: {len(tasks)} 次登录")
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_task = {
                executor.submit(self._test_login, *task): task 
                for task in tasks
            }
            
            for future in as_completed(future_to_task):
                task = future_to_task[future]
                try:
                    success, info = future.result()
                    if success:
                        self._record_success(*task)
                except Exception as e:
                    self.logger.error(f"任务执行错误: {task} - {e}")
        
        self.logger.info(f"扫描完成! 发现弱口令: {len(self.successful_logins)} 个")
        self.logger.info(f"结果已保存到: {self.result_file}")
        self.logger.info(f"详细日志: {self.log_file}")
        
        return self.successful_logins


def main():
    parser = argparse.ArgumentParser(description='弱口令扫描工具')
    parser.add_argument('--targets', required=True, help='目标列表文件路径，格式：host port protocol')
    parser.add_argument('--protocols', required=True, help='协议列表，用逗号分隔，如：ssh,mysql,redis,ftp')
    parser.add_argument('--users', required=True, help='用户名字典文件路径')
    parser.add_argument('--passwords', required=True, help='密码字典文件路径')
    parser.add_argument('--threads', type=int, default=10, help='并发线程数，默认10')
    parser.add_argument('--timeout', type=int, default=5, help='连接超时时间（秒），默认5')
    parser.add_argument('--output', default='./logs', help='输出目录，默认./logs')
    
    args = parser.parse_args()
    
    protocols = [p.strip().lower() for p in args.protocols.split(',')]
    
    scanner = WeakPasswordScanner(
        targets_file=args.targets,
        protocols=protocols,
        users_file=args.users,
        passwords_file=args.passwords,
        threads=args.threads,
        timeout=args.timeout,
        output_dir=args.output
    )
    
    scanner.scan()


if __name__ == '__main__':
    main()
