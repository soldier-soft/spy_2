# Database module - MongoDB connection and operations
from .connection import db, client
from .indexes import create_indexes

__all__ = ['db', 'client', 'create_indexes']
