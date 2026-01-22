# backend/log/log_storage.py
"""Log storage utilities."""

import os
from datetime import datetime
from pathlib import Path


class LogStorage:
    """Handle log storage to files."""
    
    LOG_DIR = os.path.join(os.path.dirname(__file__), "../logs")
    
    @staticmethod
    def ensure_log_directory():
        """Create log directory if it doesn't exist."""
        Path(LogStorage.LOG_DIR).mkdir(parents=True, exist_ok=True)
    
    @staticmethod
    def get_log_filename(log_type: str = "audit") -> str:
        """
        Get log filename for today.
        
        Args:
            log_type: Type of log (audit, security, etc)
        
        Returns:
            Filename path
        """
        LogStorage.ensure_log_directory()
        date_str = datetime.utcnow().strftime("%Y-%m-%d")
        return os.path.join(LogStorage.LOG_DIR, f"{log_type}_{date_str}.log")
    
    @staticmethod
    def write_log(message: str, log_type: str = "audit") -> bool:
        """
        Write message to log file.
        
        Args:
            message: Log message
            log_type: Type of log
        
        Returns:
            True if successful
        """
        try:
            LogStorage.ensure_log_directory()
            filename = LogStorage.get_log_filename(log_type)
            
            with open(filename, 'a', encoding='utf-8') as f:
                timestamp = datetime.utcnow().isoformat()
                f.write(f"{timestamp} - {message}\n")
            
            return True
        except Exception as e:
            print(f"Error writing log: {e}")
            return False
    
    @staticmethod
    def read_logs(log_type: str = "audit", days: int = 1) -> list:
        """
        Read logs from file.
        
        Args:
            log_type: Type of log
            days: Number of days to read
        
        Returns:
            List of log lines
        """
        try:
            from datetime import timedelta
            logs = []
            
            for i in range(days):
                date_offset = datetime.utcnow() - timedelta(days=i)
                date_str = date_offset.strftime("%Y-%m-%d")
                filename = os.path.join(
                    LogStorage.LOG_DIR,
                    f"{log_type}_{date_str}.log"
                )
                
                if os.path.exists(filename):
                    with open(filename, 'r', encoding='utf-8') as f:
                        logs.extend(f.readlines())
            
            return logs
        except Exception as e:
            print(f"Error reading logs: {e}")
            return []
