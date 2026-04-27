#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
简化版测试服务器 - 只测试能正常工作的协议
用于测试弱口令扫描工具，无需Docker
"""

import json
import logging
import socket
import socketserver
import struct
import sys
import threading
import time
from typing import Dict, Any, List, Tuple


class TestCredentials:
    """测试用的凭证配置"""
    
    FTP_CREDENTIALS = {
        "ftpuser": "ftppass",
        "test": "test123"
    }
    
    RDP_PORT = 3389


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """多线程TCP服务器"""
    allow_reuse_address = True
    daemon_threads = True


class FTPHandler(socketserver.BaseRequestHandler):
    """模拟FTP服务（简化版）"""
    
    def handle(self):
        try:
            self.request.settimeout(5)
            
            self.request.sendall(b'220 Mock FTP Server Ready\r\n')
            
            authenticated = False
            current_user = None
            
            while True:
                try:
                    data = self.request.recv(1024)
                    if not data:
                        break
                    
                    line = data.decode('utf-8', errors='ignore').strip()
                    parts = line.split(' ', 1)
                    cmd = parts[0].upper()
                    
                    if cmd == 'USER':
                        if len(parts) > 1:
                            current_user = parts[1].strip()
                            if current_user in TestCredentials.FTP_CREDENTIALS:
                                self.request.sendall(b'331 Password required\r\n')
                            else:
                                self.request.sendall(b'331 Password required\r\n')
                        else:
                            self.request.sendall(b'501 Syntax error\r\n')
                            
                    elif cmd == 'PASS':
                        if len(parts) > 1:
                            password = parts[1].strip()
                            if current_user and TestCredentials.FTP_CREDENTIALS.get(current_user) == password:
                                authenticated = True
                                self.request.sendall(b'230 Login successful\r\n')
                            else:
                                self.request.sendall(b'530 Login incorrect\r\n')
                        else:
                            self.request.sendall(b'501 Syntax error\r\n')
                            
                    elif cmd == 'QUIT':
                        self.request.sendall(b'221 Goodbye\r\n')
                        break
                        
                    elif authenticated:
                        self.request.sendall(b'200 Command okay\r\n')
                    else:
                        self.request.sendall(b'530 Not logged in\r\n')
                        
                except socket.timeout:
                    break
                except:
                    break
                    
        except:
            pass


class RDPHandler(socketserver.BaseRequestHandler):
    """模拟RDP服务（简化版）- 只响应TPKT握手"""
    
    def handle(self):
        try:
            self.request.settimeout(5)
            
            data = self.request.recv(1024)
            if data and len(data) >= 4:
                tpkt_version = data[0]
                if tpkt_version == 3:
                    response = (
                        b'\x03\x00\x00\x0b' +
                        b'\x06\xd0\x00\x00\x12\x34\x00'
                    )
                    self.request.sendall(response)
                    
        except:
            pass


class MockTestServer:
    """模拟测试服务器"""
    
    def __init__(self, base_port: int = 22200):
        self.base_port = base_port
        self.servers: Dict[str, Tuple[ThreadedTCPServer, int]] = {}
        self.server_threads: List[threading.Thread] = []
        self.running = False
        
        self.logger = logging.getLogger(__name__)
        handler = logging.StreamHandler()
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        handler.setFormatter(formatter)
        self.logger.addHandler(handler)
        self.logger.setLevel(logging.INFO)
    
    def _create_server(self, name: str, port: int, handler_class) -> bool:
        """创建单个服务"""
        try:
            server = ThreadedTCPServer(('127.0.0.1', port), handler_class)
            self.servers[name] = (server, port)
            self.logger.info(f"✓ {name}服务已创建，端口: {port}")
            return True
        except Exception as e:
            self.logger.error(f"✗ 创建{name}服务失败: {e}")
            return False
    
    def start(self) -> Dict[str, int]:
        """启动所有服务"""
        self.logger.info("=" * 60)
        self.logger.info("启动模拟测试服务")
        self.logger.info("=" * 60)
        
        ports = {
            'ftp': self.base_port,
            'rdp': self.base_port + 1
        }
        
        self._create_server('ftp', ports['ftp'], FTPHandler)
        self._create_server('rdp', ports['rdp'], RDPHandler)
        
        for name, (server, port) in self.servers.items():
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.server_threads.append(thread)
        
        self.running = True
        
        self.logger.info("-" * 60)
        self.logger.info("所有服务已启动")
        self.logger.info("-" * 60)
        for name, (server, port) in self.servers.items():
            self.logger.info(f"  {name}: 127.0.0.1:{port}")
        
        self.logger.info("-" * 60)
        self.logger.info("测试凭证:")
        self.logger.info(f"  FTP:   ftpuser / ftppass, test / test123")
        self.logger.info(f"  RDP:   仅指纹检测（无完整认证）")
        self.logger.info("=" * 60)
        
        return {name: port for name, (server, port) in self.servers.items()}
    
    def stop(self):
        """停止所有服务"""
        self.logger.info("正在停止测试服务...")
        for name, (server, port) in self.servers.items():
            try:
                server.shutdown()
                self.logger.info(f"✓ {name}服务已停止")
            except:
                pass
        self.running = False
        self.logger.info("所有服务已停止")
    
    def get_expected_results(self, ports: Dict[str, int]) -> Dict[str, Any]:
        """获取预期结果"""
        return {
            "description": "模拟测试服务的预期弱口令",
            "expected_logins": [
                {
                    "host": "127.0.0.1",
                    "port": ports['ftp'],
                    "protocol": "ftp",
                    "username": "ftpuser",
                    "password": "ftppass"
                },
                {
                    "host": "127.0.0.1",
                    "port": ports['ftp'],
                    "protocol": "ftp",
                    "username": "test",
                    "password": "test123"
                }
            ]
        }


def create_test_targets_file(ports: Dict[str, int], filepath: str):
    """创建测试用的目标文件"""
    content = f"""# 测试目标文件 - 自动生成
# 格式: host port protocol

# FTP服务
127.0.0.1 {ports['ftp']} ftp
"""
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(content)


def create_test_users_file(filepath: str):
    """创建测试用的用户名字典"""
    content = """# 测试用户名字典

# FTP用户
ftpuser
test

# 其他测试用户
user
admin
"""
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(content)


def create_test_passwords_file(filepath: str):
    """创建测试用的密码字典"""
    content = """# 测试密码字典

# FTP密码
ftppass
test123

# 其他弱口令
password
123456
test
"""
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(content)


def run_full_test():
    """运行完整测试"""
    import tempfile
    import os
    
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )
    logger = logging.getLogger(__name__)
    
    logger.info("=" * 60)
    logger.info("弱口令扫描工具 - 完整测试")
    logger.info("=" * 60)
    
    temp_dir = tempfile.mkdtemp(prefix="wp_scan_test_")
    logger.info(f"临时目录: {temp_dir}")
    
    targets_file = os.path.join(temp_dir, "targets.txt")
    users_file = os.path.join(temp_dir, "users.txt")
    passwords_file = os.path.join(temp_dir, "passwords.txt")
    expected_file = os.path.join(temp_dir, "expected.json")
    output_dir = os.path.join(temp_dir, "logs")
    
    try:
        server = MockTestServer(base_port=22300)
        ports = server.start()
        
        time.sleep(0.5)
        
        create_test_targets_file(ports, targets_file)
        create_test_users_file(users_file)
        create_test_passwords_file(passwords_file)
        
        expected_data = server.get_expected_results(ports)
        with open(expected_file, 'w', encoding='utf-8') as f:
            json.dump(expected_data, f, ensure_ascii=False, indent=2)
        
        logger.info("\n" + "=" * 60)
        logger.info("运行扫描...")
        logger.info("=" * 60)
        
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from weak_pass_scanner import WeakPasswordScanner
        
        scanner = WeakPasswordScanner(
            targets_file=targets_file,
            protocols=['ftp'],
            users_file=users_file,
            passwords_file=passwords_file,
            threads=3,
            timeout=3,
            output_dir=output_dir,
            debug=False
        )
        
        results = scanner.scan()
        
        logger.info("\n" + "=" * 60)
        logger.info("对比验证...")
        logger.info("=" * 60)
        
        from comparison import compare_results
        
        compare_result = compare_results(
            results["successful"],
            expected_file,
            scanner.logger
        )
        
        logger.info("\n" + "=" * 60)
        logger.info("测试结果汇总")
        logger.info("=" * 60)
        
        actual_count = len(results["successful"])
        expected_count = len(expected_data["expected_logins"])
        
        matched = compare_result["statistics"]["matched_count"]
        missing = compare_result["statistics"]["missing_count"]
        unexpected = compare_result["statistics"]["unexpected_count"]
        
        logger.info(f"预期成功登录数: {expected_count}")
        logger.info(f"实际成功登录数: {actual_count}")
        logger.info(f"匹配成功: {matched}")
        logger.info(f"遗漏: {missing}")
        logger.info(f"误报: {unexpected}")
        
        if compare_result["success"]:
            logger.info("\n" + "✓" * 60)
            logger.info("✓ 测试通过! 所有预期的弱口令都被正确检测")
            logger.info("✓" * 60)
            test_passed = True
        else:
            logger.info("\n" + "✗" * 60)
            logger.info("✗ 测试失败! 检测结果与预期不一致")
            logger.info("✗" * 60)
            test_passed = False
        
        server.stop()
        
        return test_passed
        
    except Exception as e:
        logger.error(f"测试过程中发生错误: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        try:
            import shutil
            shutil.rmtree(temp_dir, ignore_errors=True)
        except:
            pass


if __name__ == '__main__':
    success = run_full_test()
    sys.exit(0 if success else 1)
