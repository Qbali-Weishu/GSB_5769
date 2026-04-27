#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import json
import logging
import os
import socket
import struct
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from enum import Enum
from typing import List, Tuple, Optional, Dict, Any

import paramiko
import pymysql
import redis


class ConnectionResult(Enum):
    SUCCESS = "success"
    AUTH_FAILED = "auth_failed"
    NETWORK_ERROR = "network_error"
    PROTOCOL_ERROR = "protocol_error"
    TIMEOUT = "timeout"


class ProtocolScanner:
    """各种协议的登录验证器"""
    
    def __init__(self, timeout: int = 5, logger: Optional[logging.Logger] = None):
        self.timeout = timeout
        self.logger = logger if logger else logging.getLogger(__name__)
    
    def test_ssh(self, host: str, port: int, username: str, password: str) -> Tuple[ConnectionResult, str]:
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
            return ConnectionResult.SUCCESS, "SSH登录成功"
        except paramiko.AuthenticationException:
            return ConnectionResult.AUTH_FAILED, "SSH认证失败"
        except paramiko.SSHException as e:
            return ConnectionResult.PROTOCOL_ERROR, f"SSH协议错误: {e}"
        except socket.timeout:
            return ConnectionResult.TIMEOUT, f"SSH连接超时 ({self.timeout}秒)"
        except socket.error as e:
            return ConnectionResult.NETWORK_ERROR, f"SSH网络错误: {e}"
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, f"SSH未知错误: {e}"
    
    def test_mysql(self, host: str, port: int, username: str, password: str) -> Tuple[ConnectionResult, str]:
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
            return ConnectionResult.SUCCESS, "MySQL登录成功"
        except pymysql.err.OperationalError as e:
            err_str = str(e)
            if "Access denied" in err_str or "using password" in err_str:
                return ConnectionResult.AUTH_FAILED, f"MySQL认证失败: {e}"
            elif "Can't connect" in err_str or "Connection refused" in err_str:
                return ConnectionResult.NETWORK_ERROR, f"MySQL网络错误: {e}"
            elif "timeout" in err_str.lower():
                return ConnectionResult.TIMEOUT, f"MySQL连接超时: {e}"
            else:
                return ConnectionResult.PROTOCOL_ERROR, f"MySQL操作错误: {e}"
        except socket.timeout:
            return ConnectionResult.TIMEOUT, f"MySQL连接超时 ({self.timeout}秒)"
        except socket.error as e:
            return ConnectionResult.NETWORK_ERROR, f"MySQL网络错误: {e}"
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, f"MySQL未知错误: {e}"
    
    def test_redis(self, host: str, port: int, username: str, password: str) -> Tuple[ConnectionResult, str]:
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
            return ConnectionResult.SUCCESS, "Redis登录成功"
        except redis.AuthenticationError:
            return ConnectionResult.AUTH_FAILED, "Redis认证失败"
        except redis.ResponseError as e:
            err_str = str(e)
            if "NOAUTH" in err_str or "wrong password" in err_str.lower():
                return ConnectionResult.AUTH_FAILED, f"Redis认证失败: {e}"
            else:
                return ConnectionResult.PROTOCOL_ERROR, f"Redis协议错误: {e}"
        except redis.ConnectionError as e:
            if "timeout" in str(e).lower():
                return ConnectionResult.TIMEOUT, f"Redis连接超时: {e}"
            else:
                return ConnectionResult.NETWORK_ERROR, f"Redis连接错误: {e}"
        except socket.timeout:
            return ConnectionResult.TIMEOUT, f"Redis连接超时 ({self.timeout}秒)"
        except socket.error as e:
            return ConnectionResult.NETWORK_ERROR, f"Redis网络错误: {e}"
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, f"Redis未知错误: {e}"
    
    def test_ftp(self, host: str, port: int, username: str, password: str) -> Tuple[ConnectionResult, str]:
        """测试FTP连接"""
        import ftplib
        try:
            ftp = ftplib.FTP()
            ftp.connect(host, port, timeout=self.timeout)
            ftp.login(username, password)
            ftp.quit()
            return ConnectionResult.SUCCESS, "FTP登录成功"
        except ftplib.error_perm as e:
            err_str = str(e)
            if "530" in err_str or "Login incorrect" in err_str:
                return ConnectionResult.AUTH_FAILED, f"FTP认证失败: {e}"
            else:
                return ConnectionResult.PROTOCOL_ERROR, f"FTP权限错误: {e}"
        except ftplib.all_errors as e:
            err_str = str(e)
            if "timed out" in err_str or "timeout" in err_str.lower():
                return ConnectionResult.TIMEOUT, f"FTP连接超时: {e}"
            elif "refused" in err_str or "unreachable" in err_str:
                return ConnectionResult.NETWORK_ERROR, f"FTP网络错误: {e}"
            else:
                return ConnectionResult.PROTOCOL_ERROR, f"FTP错误: {e}"
        except socket.timeout:
            return ConnectionResult.TIMEOUT, f"FTP连接超时 ({self.timeout}秒)"
        except socket.error as e:
            return ConnectionResult.NETWORK_ERROR, f"FTP网络错误: {e}"
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, f"FTP未知错误: {e}"
    
    def test_rdp(self, host: str, port: int, username: str, password: str) -> Tuple[ConnectionResult, str]:
        """
        测试RDP服务检测（简化版）
        
        仅检测：
        1. 端口是否开放
        2. 是否响应RDP协议握手（TPKT/X.224）
        
        不进行完整认证检测，因为：
        - RDP完整认证需要NLA (Network Level Authentication)
        - 跨平台实现复杂
        - 主要用于检测RDP服务是否存在
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            try:
                sock.connect((host, port))
            except socket.timeout:
                return ConnectionResult.TIMEOUT, f"RDP连接超时 ({self.timeout}秒)"
            except socket.error as e:
                return ConnectionResult.NETWORK_ERROR, f"RDP端口未开放或无法连接: {e}"
            
            try:
                tpkt_header = struct.pack('!BBH', 3, 0, 11)
                x224_cookie = b''
                x224_header = struct.pack('!BBB', 
                    6 + len(x224_cookie) + 1 + 8,
                    0xE0,
                    0
                )
                protocol_negotiation = (
                    b'\x01\x00' +
                    struct.pack('<H', 8) +
                    struct.pack('<I', 0x00000008)
                )
                
                initial_pdu = tpkt_header + x224_header + x224_cookie + b'\x00' + protocol_negotiation
                sock.sendall(initial_pdu)
                
                response = sock.recv(1024)
                sock.close()
                
                if len(response) >= 4:
                    tpkt_version = response[0]
                    if tpkt_version == 3:
                        return ConnectionResult.NETWORK_ERROR, f"RDP服务检测成功 - 端口开放且响应RDP协议指纹，但完整认证检测受限（需要Windows环境或xfreerdp工具）"
                
                return ConnectionResult.PROTOCOL_ERROR, "RDP端口开放但协议响应异常"
                
            except socket.timeout:
                sock.close()
                return ConnectionResult.TIMEOUT, f"RDP协议交换超时 ({self.timeout}秒)"
            except socket.error as e:
                sock.close()
                return ConnectionResult.NETWORK_ERROR, f"RDP网络错误: {e}"
                
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, f"RDP检测错误: {e}"


class TargetValidator:
    """目标格式校验器"""
    
    VALID_PROTOCOLS = {'ssh', 'mysql', 'redis', 'ftp', 'rdp'}
    
    FORMAT_EXAMPLE = """
格式示例：
  localhost 22 ssh
  192.168.1.1 3306 mysql
  10.0.0.5 6379 redis
  server.example.com 21 ftp
  
每行格式：[主机/IP] [端口] [协议]
支持的协议：ssh, mysql, redis, ftp, rdp
"""
    
    @staticmethod
    def validate_host(host: str) -> Tuple[bool, str]:
        """验证主机名或IP地址"""
        if not host or not host.strip():
            return False, "主机名不能为空"
        
        host = host.strip()
        
        import re
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ipv4_pattern, host):
            octets = host.split('.')
            for octet in octets:
                if not 0 <= int(octet) <= 255:
                    return False, f"无效的IP地址: {host}"
            return True, ""
        
        if len(host) > 255:
            return False, f"主机名太长: {host}"
        
        hostname_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$'
        if re.match(hostname_pattern, host):
            return True, ""
        
        if host == 'localhost':
            return True, ""
        
        return False, f"无效的主机格式: {host}"
    
    @staticmethod
    def validate_port(port_str: str) -> Tuple[bool, int, str]:
        """验证端口号"""
        try:
            port = int(port_str)
            if not 1 <= port <= 65535:
                return False, 0, f"端口号必须在1-65535之间: {port_str}"
            return True, port, ""
        except ValueError:
            return False, 0, f"无效的端口号格式: {port_str}"
    
    @staticmethod
    def validate_protocol(protocol: str) -> Tuple[bool, str, str]:
        """验证协议类型"""
        protocol_lower = protocol.strip().lower()
        if protocol_lower not in TargetValidator.VALID_PROTOCOLS:
            return False, "", f"不支持的协议: {protocol}，支持的协议: {', '.join(TargetValidator.VALID_PROTOCOLS)}"
        return True, protocol_lower, ""
    
    @staticmethod
    def validate_target_line(line: str, line_number: int) -> Tuple[bool, Optional[Tuple[str, int, str]], str]:
        """
        验证单行目标配置
        
        Returns:
            (是否有效, (主机, 端口, 协议)或None, 错误信息)
        """
        line = line.strip()
        if not line or line.startswith('#'):
            return True, None, ""
        
        parts = line.split()
        if len(parts) < 3:
            error_msg = (
                f"第{line_number}行格式错误: '{line}'\n"
                f"  需要3个字段 (host port protocol)，实际只有{len(parts)}个\n"
                f"  {TargetValidator.FORMAT_EXAMPLE}"
            )
            return False, None, error_msg
        
        host = parts[0]
        port_str = parts[1]
        protocol = parts[2]
        
        valid, msg = TargetValidator.validate_host(host)
        if not valid:
            error_msg = (
                f"第{line_number}行错误: {msg}\n"
                f"  行内容: '{line}'\n"
                f"  {TargetValidator.FORMAT_EXAMPLE}"
            )
            return False, None, error_msg
        
        valid, port, msg = TargetValidator.validate_port(port_str)
        if not valid:
            error_msg = (
                f"第{line_number}行错误: {msg}\n"
                f"  行内容: '{line}'\n"
                f"  {TargetValidator.FORMAT_EXAMPLE}"
            )
            return False, None, error_msg
        
        valid, protocol_lower, msg = TargetValidator.validate_protocol(protocol)
        if not valid:
            error_msg = (
                f"第{line_number}行错误: {msg}\n"
                f"  行内容: '{line}'\n"
                f"  {TargetValidator.FORMAT_EXAMPLE}"
            )
            return False, None, error_msg
        
        return True, (host, port, protocol_lower), ""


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
        output_dir: str = "./logs",
        debug: bool = False
    ):
        self.targets_file = targets_file
        self.protocols = protocols
        self.users_file = users_file
        self.passwords_file = passwords_file
        self.threads = threads
        self.timeout = timeout
        self.output_dir = output_dir
        self.debug = debug
        
        self.scanner = ProtocolScanner(timeout=timeout)
        self.successful_logins: List[Dict[str, Any]] = []
        
        self.lock = threading.Lock()
        self._setup_logging()
        
        self.logger.info("弱口令扫描器初始化完成")
        self.logger.info(f"配置: 目标文件={targets_file}, 协议={protocols}, 线程数={threads}, 超时={timeout}秒")
    
    def _setup_logging(self):
        """设置日志"""
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_file = os.path.join(self.output_dir, f"scan_result_{timestamp}.log")
        self.result_file = os.path.join(self.output_dir, f"successful_logins_{timestamp}.json")
        
        log_level = logging.DEBUG if self.debug else logging.INFO
        
        logger = logging.getLogger()
        logger.setLevel(log_level)
        
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
        
        file_handler = logging.FileHandler(self.log_file, encoding='utf-8')
        file_handler.setLevel(log_level)
        
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.INFO)
        
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)
        
        logger.addHandler(file_handler)
        logger.addHandler(console_handler)
        
        self.logger = logging.getLogger(__name__)
        self.scanner.logger = self.logger
    
    def _load_targets(self) -> List[Tuple[str, int, str]]:
        """加载并验证目标列表"""
        targets = []
        errors = []
        
        if not os.path.exists(self.targets_file):
            raise FileNotFoundError(f"目标文件不存在: {self.targets_file}")
        
        self.logger.info(f"正在加载目标文件: {self.targets_file}")
        
        with open(self.targets_file, 'r', encoding='utf-8') as f:
            for line_number, line in enumerate(f, 1):
                valid, target, msg = TargetValidator.validate_target_line(line, line_number)
                
                if not valid:
                    errors.append(msg)
                    self.logger.error(f"目标格式错误: {msg}")
                    continue
                
                if target:
                    host, port, protocol = target
                    if protocol in self.protocols:
                        targets.append((host, port, protocol))
                        self.logger.debug(f"加载目标: {host}:{port} ({protocol})")
                    else:
                        self.logger.debug(f"跳过目标 {host}:{port}，协议 {protocol} 不在扫描列表中")
        
        if errors:
            error_summary = (
                f"\n{'='*60}\n"
                f"目标文件格式错误汇总 ({len(errors)} 个错误):\n"
                f"{'='*60}\n"
            )
            for i, err in enumerate(errors, 1):
                error_summary += f"\n错误 {i}:\n{err}\n"
            self.logger.error(error_summary)
            raise ValueError(f"目标文件存在格式错误，请检查上述提示")
        
        if not targets:
            raise ValueError(f"没有加载到有效的目标，请检查目标文件格式和协议配置")
        
        self.logger.info(f"成功加载 {len(targets)} 个有效目标")
        return targets
    
    def _load_users(self) -> List[str]:
        """加载用户名字典"""
        if not os.path.exists(self.users_file):
            raise FileNotFoundError(f"用户名字典文件不存在: {self.users_file}")
        
        users = []
        with open(self.users_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    users.append(line)
        
        if not users:
            raise ValueError(f"用户名字典为空: {self.users_file}")
        
        self.logger.info(f"加载用户名: {len(users)} 个")
        return users
    
    def _load_passwords(self) -> List[str]:
        """加载密码字典"""
        if not os.path.exists(self.passwords_file):
            raise FileNotFoundError(f"密码字典文件不存在: {self.passwords_file}")
        
        passwords = []
        with open(self.passwords_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    passwords.append(line)
        
        if not passwords:
            raise ValueError(f"密码字典为空: {self.passwords_file}")
        
        self.logger.info(f"加载密码: {len(passwords)} 个")
        return passwords
    
    def _record_result(
        self, 
        host: str, 
        port: int, 
        protocol: str, 
        username: str, 
        password: str, 
        result: ConnectionResult, 
        message: str
    ):
        """记录扫描结果"""
        if result == ConnectionResult.SUCCESS:
            login_info = {
                "host": host,
                "port": port,
                "protocol": protocol,
                "username": username,
                "password": password,
                "timestamp": datetime.now().isoformat(),
                "result": result.value,
                "message": message
            }
            
            with self.lock:
                self.successful_logins.append(login_info)
            
            self.logger.info(f"[成功] {protocol}://{host}:{port} - {username}:{password}")
        elif result == ConnectionResult.NETWORK_ERROR:
            self.logger.warning(f"[网络错误] {protocol}://{host}:{port} - {message}")
        elif result == ConnectionResult.TIMEOUT:
            self.logger.warning(f"[超时] {protocol}://{host}:{port} - {message}")
        elif result == ConnectionResult.AUTH_FAILED:
            if self.debug:
                self.logger.debug(f"[认证失败] {protocol}://{host}:{port} - {username}:{password}")
        else:
            if self.debug:
                self.logger.debug(f"[{result.value}] {protocol}://{host}:{port} - {message}")
    
    def _test_login(
        self, 
        host: str, 
        port: int, 
        protocol: str, 
        username: str, 
        password: str
    ) -> Tuple[ConnectionResult, str, str, int, str, str, str]:
        """测试单个登录"""
        try:
            if protocol == 'ssh':
                result, message = self.scanner.test_ssh(host, port, username, password)
            elif protocol == 'mysql':
                result, message = self.scanner.test_mysql(host, port, username, password)
            elif protocol == 'redis':
                result, message = self.scanner.test_redis(host, port, username, password)
            elif protocol == 'ftp':
                result, message = self.scanner.test_ftp(host, port, username, password)
            elif protocol == 'rdp':
                result, message = self.scanner.test_rdp(host, port, username, password)
            else:
                result = ConnectionResult.PROTOCOL_ERROR
                message = f"不支持的协议: {protocol}"
            
            return result, message, host, port, protocol, username, password
            
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, str(e), host, port, protocol, username, password
    
    def _write_results(self):
        """统一写入扫描结果（仅成功登录）"""
        self.logger.info("正在保存扫描结果...")
        
        if self.successful_logins:
            with open(self.result_file, 'w', encoding='utf-8') as f:
                json.dump({
                    "scan_info": {
                        "timestamp": datetime.now().isoformat(),
                        "total_successful": len(self.successful_logins)
                    },
                    "successful_logins": self.successful_logins
                }, f, ensure_ascii=False, indent=2)
            self.logger.info(f"成功登录结果已保存到: {self.result_file}")
        else:
            self.logger.info("没有发现成功登录，跳过结果文件写入")
    
    def scan(self) -> Dict[str, Any]:
        """开始扫描"""
        self.logger.info("=" * 60)
        self.logger.info("开始弱口令扫描")
        self.logger.info("=" * 60)
        
        try:
            targets = self._load_targets()
            users = self._load_users()
            passwords = self._load_passwords()
        except Exception as e:
            self.logger.error(f"加载配置失败: {e}")
            raise
        
        tasks = []
        for host, port, protocol in targets:
            if protocol == 'redis':
                for password in passwords:
                    tasks.append((host, port, protocol, "", password))
            else:
                for username in users:
                    for password in passwords:
                        tasks.append((host, port, protocol, username, password))
        
        total_tasks = len(tasks)
        self.logger.info(f"总共需要尝试: {total_tasks} 次登录")
        self.logger.info(f"使用 {self.threads} 个并发线程")
        self.logger.info("-" * 60)
        
        completed = 0
        successful_count = 0
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_task = {
                executor.submit(self._test_login, *task): task 
                for task in tasks
            }
            
            for future in as_completed(future_to_task):
                try:
                    result, message, host, port, protocol, username, password = future.result()
                    self._record_result(host, port, protocol, username, password, result, message)
                    
                    completed += 1
                    if result == ConnectionResult.SUCCESS:
                        successful_count += 1
                    
                    if completed % 100 == 0 or completed == total_tasks:
                        self.logger.info(f"进度: {completed}/{total_tasks} ({(completed/total_tasks*100):.1f}%) - 已发现 {successful_count} 个弱口令")
                        
                except Exception as e:
                    task = future_to_task[future]
                    self.logger.error(f"任务执行错误 {task}: {e}")
                    completed += 1
        
        self.logger.info("-" * 60)
        self.logger.info("扫描完成!")
        self.logger.info(f"  成功登录: {len(self.successful_logins)} 个")
        self.logger.info("=" * 60)
        
        self._write_results()
        
        return {
            "successful": self.successful_logins,
            "statistics": {
                "total_attempts": total_tasks,
                "successful_count": len(self.successful_logins)
            }
        }


def main():
    parser = argparse.ArgumentParser(description='弱口令扫描工具 - 支持SSH、MySQL、Redis、FTP、RDP等协议')
    
    parser.add_argument('--targets', required=True, help='目标列表文件路径，格式：host port protocol')
    parser.add_argument('--protocols', required=True, help='协议列表，用逗号分隔，如：ssh,mysql,redis,ftp,rdp')
    parser.add_argument('--users', required=True, help='用户名字典文件路径')
    parser.add_argument('--passwords', required=True, help='密码字典文件路径')
    parser.add_argument('--threads', type=int, default=10, help='并发线程数，默认10')
    parser.add_argument('--timeout', type=int, default=5, help='连接超时时间（秒），默认5')
    parser.add_argument('--output', default='./logs', help='输出目录，默认./logs')
    parser.add_argument('--debug', action='store_true', help='启用调试模式，显示详细日志')
    parser.add_argument('--compare', type=str, default=None, help='与预期结果文件对比验证')
    
    args = parser.parse_args()
    
    protocols = [p.strip().lower() for p in args.protocols.split(',')]
    
    for protocol in protocols:
        if protocol not in TargetValidator.VALID_PROTOCOLS:
            print(f"错误: 不支持的协议 '{protocol}'")
            print(f"支持的协议: {', '.join(TargetValidator.VALID_PROTOCOLS)}")
            sys.exit(1)
    
    scanner = WeakPasswordScanner(
        targets_file=args.targets,
        protocols=protocols,
        users_file=args.users,
        passwords_file=args.passwords,
        threads=args.threads,
        timeout=args.timeout,
        output_dir=args.output,
        debug=args.debug
    )
    
    try:
        results = scanner.scan()
        
        if args.compare:
            from comparison import compare_results
            compare_results(results["successful"], args.compare, scanner.logger)
        
        sys.exit(0)
        
    except KeyboardInterrupt:
        scanner.logger.info("扫描被用户中断")
        scanner._write_results()
        sys.exit(1)
    except Exception as e:
        scanner.logger.error(f"扫描失败: {e}")
        if scanner.debug:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
