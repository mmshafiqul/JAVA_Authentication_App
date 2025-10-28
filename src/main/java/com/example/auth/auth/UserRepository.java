package com.example.auth.auth;

import com.example.auth.auth.model.User;

public interface UserRepository {
    void save(User user);
    User findByUsername(String username);
}
