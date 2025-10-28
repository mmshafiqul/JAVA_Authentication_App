package com.example.auth.auth;

import com.example.auth.auth.model.User;

import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;

public class InMemoryUserRepository implements UserRepository {
    private final Map<String, User> store = new ConcurrentHashMap<>();

    @Override
    public void save(User user) {
        store.put(user.getUsername(), user);
    }

    @Override
    public User findByUsername(String username) {
        return store.get(username);
    }
}
